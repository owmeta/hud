using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using System.IO;
using System.Net;
using System.Net.Http;

namespace Owmeta.Authentication
{
    /// <summary>Why a sign in or a token refresh did not work.</summary>
    public enum AuthFailure
    {
        /// <summary>The email or the password is wrong, or the account is locked.</summary>
        WrongCredentials,
        /// <summary>The password is right but the email was never verified.</summary>
        NotVerified,
        /// <summary>The saved session was ended or has expired: signing in again is the only way on.</summary>
        SessionEnded,
        /// <summary>The login server could not be reached. Nothing is known about the session.</summary>
        Unreachable,
        /// <summary>The login server answered with something unexpected. Nothing is known about the session.</summary>
        ServerError
    }

    public class AuthException : Exception
    {
        public AuthFailure Failure { get; }

        public AuthException(AuthFailure failure, string message, Exception? inner = null) : base(message, inner)
        {
            Failure = failure;
        }

        /// <summary>A failure that says nothing about the session: trying again later can work.</summary>
        public bool IsTemporary => Failure is AuthFailure.Unreachable or AuthFailure.ServerError;
    }

    public class KeycloakAuth
    {
        public const string DefaultUrl = "https://id.owmeta.io";

        private const string Realm = "owmeta";
        private const string ClientId = "default-client";
        private const string Scope = "openid offline_access";

        // One client for the life of the app. The timeout keeps a dead network from freezing a sign in.
        private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };

        private readonly string tokenEndpoint;
        private readonly string logoutEndpoint;

        public KeycloakAuth(string baseUrl = DefaultUrl)
        {
            var realmUrl = $"{baseUrl.TrimEnd('/')}/realms/{Realm}/protocol/openid-connect";
            tokenEndpoint = $"{realmUrl}/token";
            logoutEndpoint = $"{realmUrl}/logout";
        }

        public virtual Task<KeycloakConnectOutput> Authenticate(string email, string password) =>
            RequestTokens(new Dictionary<string, string>
            {
                {"grant_type", "password"},
                {"client_id", ClientId},
                {"username", email},
                {"password", password},
                {"scope", Scope}
            }, signingIn: true);

        public virtual Task<KeycloakConnectOutput> RefreshToken(string refreshToken) =>
            RequestTokens(new Dictionary<string, string>
            {
                {"grant_type", "refresh_token"},
                {"client_id", ClientId},
                {"refresh_token", refreshToken},
                {"scope", Scope}
            }, signingIn: false);

        private async Task<KeycloakConnectOutput> RequestTokens(Dictionary<string, string> form, bool signingIn)
        {
            HttpStatusCode status;
            string body;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint) { Content = new FormUrlEncodedContent(form) };
                request.Headers.Accept.ParseAdd("application/json");
                using var response = await Http.SendAsync(request);
                status = response.StatusCode;
                body = await response.Content.ReadAsStringAsync();
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
            {
                throw new AuthException(AuthFailure.Unreachable, "The login server could not be reached.", ex);
            }

            if ((int)status is >= 200 and < 300)
            {
                var tokens = ParseTokens(body);
                if (tokens != null) return tokens;
                throw new AuthException(AuthFailure.ServerError, "The login server sent an answer the HUD could not read.");
            }
            throw Classify(status, body, signingIn);
        }

        public static KeycloakConnectOutput? ParseTokens(string body)
        {
            try
            {
                var tokens = JsonConvert.DeserializeObject<KeycloakConnectOutput>(body);
                return string.IsNullOrEmpty(tokens?.access_token) || string.IsNullOrEmpty(tokens.refresh_token) ? null : tokens;
            }
            catch (JsonException)
            {
                return null;
            }
        }

        /// <summary>
        /// Reads a refusal from the login server. Only an answer that really speaks about the account or
        /// the session counts as one: a gateway error or a page from a proxy must never sign anyone out.
        /// </summary>
        public static AuthException Classify(HttpStatusCode status, string body, bool signingIn)
        {
            string? error = null, description = null;
            try
            {
                // Any other shape, such as a gateway's {"error":{"code":502}}, is not the login server speaking
                if (!string.IsNullOrWhiteSpace(body) && JToken.Parse(body) is JObject json)
                {
                    error = StringField(json, "error");
                    description = StringField(json, "error_description");
                }
            }
            catch (JsonException)
            {
                // Not JSON: not an answer from the login server itself
            }

            var refused = status is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized;
            if (error == "invalid_grant" && refused)
            {
                if (!signingIn)
                    return new AuthException(AuthFailure.SessionEnded, "Your session has ended.");
                // The login server checks the password before anything it still wants from the account
                if (description == "Account is not fully set up")
                    return new AuthException(AuthFailure.NotVerified, "Your email is not verified yet.");
                if (description == "Account disabled")
                    return new AuthException(AuthFailure.WrongCredentials, "This account is disabled.");
                return new AuthException(AuthFailure.WrongCredentials, "Wrong email or password.");
            }
            return new AuthException(AuthFailure.ServerError, $"The login server answered with an error ({(int)status}).");
        }

        private static string? StringField(JObject json, string name) =>
            json.TryGetValue(name, out var value) && value.Type == JTokenType.String ? value.Value<string>() : null;

        /// <summary>
        /// Ends the session this refresh token belongs to, and only that one. The revoke endpoint is not
        /// used on purpose: given a refresh token it ends every session of the user for the client,
        /// which the website shares, so the user would be signed out everywhere.
        /// </summary>
        public virtual async Task EndSession(string refreshToken)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, logoutEndpoint)
                {
                    Content = new FormUrlEncodedContent(new Dictionary<string, string>
                    {
                        {"client_id", ClientId},
                        {"refresh_token", refreshToken}
                    })
                };
                using var response = await Http.SendAsync(request);
                if (!response.IsSuccessStatusCode)
                    throw new AuthException(AuthFailure.ServerError, $"The login server answered with an error ({(int)response.StatusCode}).");
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
            {
                throw new AuthException(AuthFailure.Unreachable, "The login server could not be reached.", ex);
            }
        }
    }

    public class KeycloakConnectOutput
    {
        public string? access_token { get; set; }
        public int expires_in { get; set; }
        public string? refresh_token { get; set; }
    }
}
