using Newtonsoft.Json;
using Newtonsoft.Json.Converters;
using Owmeta.Authentication;
using Owmeta.Model;
using System.Net.Http;
using System.Net.Http.Headers;

using Owmeta.Vision.Preparation;

namespace Owmeta.Services
{
    public class ApiService : IDisposable
    {
        private readonly HttpClient httpClient;
        private readonly LocalRecognizer recognizer = new();
        private readonly SessionManager sessions;
        private bool _disposed;
        private readonly SessionGeneration _session = new();
        // The API creates its record of the user the first time it is asked for the session
        private bool _userKnown;
        private MatchState? _lastMatchState;

        private readonly string? _overrideToken;

        public ApiService(string apiBaseUrl, SessionManager sessions)
        {
            httpClient = new HttpClient { BaseAddress = new Uri(apiBaseUrl), Timeout = TimeSpan.FromSeconds(30) };
            recognizer.Warmup();
            this.sessions = sessions;

            // If an override token is set, use it directly (for local testing with -sso-unsafe)
            if (!string.IsNullOrEmpty(App.OverrideToken))
            {
                _overrideToken = App.OverrideToken;
                Logger.Log("ApiService using override token - Keycloak auth bypassed");
            }
        }

        public bool SignedIn => _overrideToken != null || sessions.SignedIn;

        /// <summary>A new sign in starts from nothing: the previous user's match is not carried over.</summary>
        public void ResetForNewSession() => _session.Advance(() =>
        {
            _userKnown = false;
            _lastMatchState = null;
        });

        private Task<string> AccessToken() =>
            _overrideToken != null ? Task.FromResult(_overrideToken) : sessions.GetAccessToken();

        /// <summary>
        /// Whether the API refused the token itself. It answers such refusals as plain errors, so the
        /// name of the error in the body is what tells them apart from any other failure.
        /// </summary>
        public static bool IsTokenRefusal(System.Net.HttpStatusCode status, string body) =>
            status == System.Net.HttpStatusCode.Unauthorized ||
            body.Contains("ERR_NO_TOKEN_PROVIDED", StringComparison.Ordinal) ||
            body.Contains("ERR_GET_TOKEN_WITH_CLAIMS", StringComparison.Ordinal) ||
            body.Contains("ERR_SSO_INVALID_BEARER", StringComparison.Ordinal) ||
            body.Contains("Token is expired", StringComparison.OrdinalIgnoreCase);

        /// <summary>Whether the API does not know this user yet, which a call to its session endpoint fixes.</summary>
        public static bool IsUnknownUser(string body) =>
            body.Contains("ERR_GET_USER_BY_SUBJECT", StringComparison.Ordinal);

        // Best effort: when it fails the capture goes on, and is retried once if the API says so
        private async Task IntroduceUser(string token, int generation)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, "/user/session");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await httpClient.SendAsync(request);
                if (response.IsSuccessStatusCode) _session.WriteIfCurrent(generation, () => _userKnown = true);
                else Logger.Log($"Session not opened on the API: {response.StatusCode}");
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                Logger.Log($"Session not opened on the API: {ex.Message}");
            }
        }

        public async Task<ScreenshotProcessingResponse?> SendScreenshotToServer(string screenshotBase64)
        {
            var (generation, (previous, userKnown)) = _session.Snapshot(() => (_lastMatchState, _userKnown));
            // Fails here, before any work, when nobody is signed in or the session is over
            var token = await AccessToken();
            // A token fetched across a sign out may belong to whoever signed in next
            _session.Check(generation);
            if (!userKnown) await IntroduceUser(token, generation);

            return await SendScreenshotRequest(screenshotBase64, token, previous, generation, retryOnUnauthorized: _overrideToken == null);
        }

        private static object? SerializeMatchState(MatchState? matchState)
        {
            if (matchState == null) return null;
            return new
            {
                blue_team = matchState.BlueTeam != null ? new
                {
                    tank = (int)matchState.BlueTeam.Tank,
                    damage1 = (int)matchState.BlueTeam.Damage1,
                    damage2 = (int)matchState.BlueTeam.Damage2,
                    support1 = (int)matchState.BlueTeam.Support1,
                    support2 = (int)matchState.BlueTeam.Support2
                } : null,
                red_team = matchState.RedTeam != null ? new
                {
                    tank = (int)matchState.RedTeam.Tank,
                    damage1 = (int)matchState.RedTeam.Damage1,
                    damage2 = (int)matchState.RedTeam.Damage2,
                    support1 = (int)matchState.RedTeam.Support1,
                    support2 = (int)matchState.RedTeam.Support2
                } : null,
                player_hero = (int)matchState.PlayerHero,
                map = (int)matchState.Map
            };
        }

        private async Task<ScreenshotProcessingResponse?> SendScreenshotRequest(string screenshotBase64, string token, MatchState? previous, int generation, bool retryOnUnauthorized)
        {
            if (screenshotBase64.Length > FramePreparer.MaximumImageBytes * 4 / 3 + 4)
                throw new ApiException("Screenshot is too large");
            var bytes = Convert.FromBase64String(screenshotBase64);
            var capture = new CaptureJournal(bytes);
            try
            {
                // Recognition runs on this PC; only the recognized state goes to the API.
                MatchState? observedState = null;
                bool recognitionFailed = false;
                try
                {
                    observedState = (await recognizer.Recognize(bytes, capture)).State;
                }
                catch (RecognitionRejectedException) when (previous != null)
                {
                    // Not a readable scoreboard: the API keeps the previous state.
                    recognitionFailed = true;
                }
                var result = await SendRecognizedState(observedState, previous, recognitionFailed, token, generation, retryOnUnauthorized);
                result.Capture = capture;
                capture.Write("analysis-result.json", new { matchState = SerializeMatchState(result.MatchState),
                    recognizedMatchState = SerializeMatchState(result.RecognizedMatchState),
                    blueTeamAnalysis=result.BlueTeamAnalysis, redTeamAnalysis=result.RedTeamAnalysis,
                    result.PersistedBlueTeamSlots, result.PersistedRedTeamSlots, result.PersistedPlayerHero,
                    result.RecognitionFailed, result.PlayerAnalysis });
                return result;
            }
            catch (Exception ex)
            {
                capture.Write("error.json", new { type=ex.GetType().Name, message=ex.Message });
                throw;
            }
        }

        /// <summary>
        /// Sends the recognized state (or a failed recognition) with the previous state. The API merges
        /// them (server-owned history) and returns the analysis.
        /// </summary>
        private async Task<ScreenshotProcessingResponse> SendRecognizedState(MatchState? state, MatchState? previous, bool recognitionFailed,
            string token, int generation, bool retryOnUnauthorized)
        {
            var input = new { match_state = SerializeMatchState(state), previous_match_state = SerializeMatchState(previous), recognition_failed = recognitionFailed };
            var serializedInput = JsonConvert.SerializeObject(input);
            using var content = new StringContent(serializedInput, System.Text.Encoding.UTF8, "application/json");

            using var request = new HttpRequestMessage(HttpMethod.Post, "/process-match-state-authenticated") { Content = content };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var response = await httpClient.SendAsync(request);

            if (response.IsSuccessStatusCode)
            {
                var jsonResponse = await response.Content.ReadAsStringAsync();
                var result = ServerRecognitionContract.ReadResponse(jsonResponse);
                _session.WriteIfCurrent(generation, () => _lastMatchState = result.MatchState);
                Logger.Log($"Response persisted slots: blue={result.PersistedBlueTeamSlots.Count}, red={result.PersistedRedTeamSlots.Count}, recognitionFailed={result.RecognitionFailed}");
                return result;
            }

            var errorContent = await response.Content.ReadAsStringAsync();
            Logger.Log($"API request failed: {response.StatusCode} - {errorContent}");

            if (retryOnUnauthorized && IsTokenRefusal(response.StatusCode, errorContent))
            {
                // Throws when the session is over, which also tells the app to ask for a new sign in
                Logger.Log("The API refused the token - renewing it and trying once more");
                var renewed = await sessions.RenewAccessToken(token);
                _session.Check(generation);
                return await SendRecognizedState(state, previous, recognitionFailed, renewed, generation, retryOnUnauthorized: false);
            }
            if (retryOnUnauthorized && IsUnknownUser(errorContent))
            {
                await IntroduceUser(token, generation);
                _session.Check(generation);
                return await SendRecognizedState(state, previous, recognitionFailed, token, generation, retryOnUnauthorized: false);
            }

            throw new ApiException($"API request failed: {response.StatusCode}");
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            httpClient.Dispose();
            recognizer.Dispose();
        }
    }

    /// <summary>
    /// Which sign in the HUD works for. A capture notes it when it starts, so an answer that arrives
    /// after a sign out, or after a sign in as someone else, is dropped instead of crossing accounts.
    /// </summary>
    public sealed class SessionGeneration
    {
        private readonly object sync = new();
        private int value;

        /// <summary>Starts the next generation, with the reset of its state in the same step.</summary>
        public void Advance(Action reset)
        {
            lock (sync)
            {
                value++;
                reset();
            }
        }

        /// <summary>The current generation together with state read in the same step.</summary>
        public (int Generation, T State) Snapshot<T>(Func<T> read)
        {
            lock (sync) return (value, read());
        }

        /// <summary>Throws SessionChangedException when the generation is no longer the current one.</summary>
        public void Check(int generation)
        {
            lock (sync)
            {
                if (value != generation) throw new SessionChangedException();
            }
        }

        /// <summary>Writes only for the current generation, checked in the same step as the write.</summary>
        public void WriteIfCurrent(int generation, Action write)
        {
            lock (sync)
            {
                if (value != generation) throw new SessionChangedException();
                write();
            }
        }
    }

    /// <summary>The user signed out or signed in again while a capture was on its way.</summary>
    public class SessionChangedException : Exception
    {
        public SessionChangedException() : base("The session changed during the capture") { }
    }

    public class ApiException : Exception
    {
        public ApiException(string message) : base(message) { }
    }

    public class UnauthorizedException : Exception
    {
        public UnauthorizedException(string message) : base(message) { }
    }

    /// <summary>Nobody is signed in, as opposed to a session that ended.</summary>
    public class SignedOutException : UnauthorizedException
    {
        public SignedOutException() : base("Not signed in") { }
    }
}
