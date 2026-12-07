using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using Owmeta.Authentication;
using Owmeta.Services;

internal static class AccountTests
{
    public static void Run()
    {
        ClassifyTests();
        ParseTokensTests();
        ApiRefusalTests();
        SessionGenerationTests();

        var root = Path.Combine(Path.GetTempPath(), "owmeta-account-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            SessionStoreTests(root);
            SessionManagerTests(root);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    private static void ClassifyTests()
    {
        const string invalidGrant = "{\"error\":\"invalid_grant\",\"error_description\":\"Invalid user credentials\"}";
        Expect(KeycloakAuth.Classify(HttpStatusCode.Unauthorized, invalidGrant, signingIn: true).Failure == AuthFailure.WrongCredentials,
            "invalid_grant on sign in is not WrongCredentials");
        Expect(KeycloakAuth.Classify(HttpStatusCode.BadRequest, Grant("Account is not fully set up"), signingIn: true).Failure == AuthFailure.NotVerified,
            "an unverified account is not NotVerified");
        var disabled = KeycloakAuth.Classify(HttpStatusCode.BadRequest, Grant("Account disabled"), signingIn: true);
        Expect(disabled.Failure == AuthFailure.WrongCredentials && disabled.Message.Contains("disabled", StringComparison.OrdinalIgnoreCase),
            "a disabled account does not say so");
        foreach (var status in new[] { HttpStatusCode.BadRequest, HttpStatusCode.Unauthorized })
        {
            Expect(KeycloakAuth.Classify(status, Grant("Token is not active"), signingIn: false).Failure == AuthFailure.SessionEnded,
                $"invalid_grant on refresh ({(int)status}) is not SessionEnded");
        }

        var notSessionAnswers = new (HttpStatusCode Status, string Body)[]
        {
            (HttpStatusCode.BadGateway, "<html><body>502 Bad Gateway</body></html>"),
            (HttpStatusCode.InternalServerError, invalidGrant),
            (HttpStatusCode.BadRequest, "{\"error\":\"invalid_client\"}"),
            (HttpStatusCode.BadRequest, "{\"error\":{\"code\":502}}"),
            (HttpStatusCode.BadRequest, "{\"error\":[\"invalid_grant\"],\"error_description\":{\"text\":\"Account disabled\"}}"),
            (HttpStatusCode.Unauthorized, "[{\"error\":\"invalid_grant\"}]"),
            (HttpStatusCode.BadRequest, "\"invalid_grant\""),
            (HttpStatusCode.Unauthorized, ""),
            (HttpStatusCode.BadRequest, "   "),
            (HttpStatusCode.BadRequest, "{\"error\":\"invalid_grant\""),
        };
        foreach (var (status, body) in notSessionAnswers)
        {
            foreach (var signingIn in new[] { true, false })
            {
                Expect(KeycloakAuth.Classify(status, body, signingIn).Failure == AuthFailure.ServerError,
                    $"a {(int)status} answer that is not about the session is not ServerError");
            }
        }
        Console.WriteLine("PASS login server refusals: wrong credentials, not verified, disabled, session ended, and gateway, server errors or odd bodies never end a session");
    }

    private static string Grant(string description) =>
        Newtonsoft.Json.JsonConvert.SerializeObject(new { error = "invalid_grant", error_description = description });

    private static void ParseTokensTests()
    {
        var tokens = KeycloakAuth.ParseTokens("{\"access_token\":\"a1\",\"expires_in\":300,\"refresh_token\":\"r1\"}");
        Expect(tokens != null && tokens.access_token == "a1" && tokens.refresh_token == "r1" && tokens.expires_in == 300,
            "valid tokens were not read");
        Expect(KeycloakAuth.ParseTokens("{\"access_token\":\"a1\",\"expires_in\":300}") == null, "tokens without a refresh token were accepted");
        Expect(KeycloakAuth.ParseTokens("<html>not json</html>") == null, "an answer that is not JSON was accepted");
        Console.WriteLine("PASS token answers: valid, missing refresh token, not JSON");
    }

    private static void ApiRefusalTests()
    {
        foreach (var name in new[] { "ERR_NO_TOKEN_PROVIDED", "ERR_GET_TOKEN_WITH_CLAIMS", "ERR_SSO_INVALID_BEARER", "Token is expired" })
        {
            Expect(ApiService.IsTokenRefusal(HttpStatusCode.InternalServerError, $"{{\"error\":\"{name}\"}}"), $"{name} is not a token refusal");
        }
        Expect(ApiService.IsTokenRefusal(HttpStatusCode.Unauthorized, ""), "a 401 is not a token refusal");
        const string unrelated = "{\"error\":\"ERR_DATABASE\",\"message\":\"something broke\"}";
        Expect(!ApiService.IsTokenRefusal(HttpStatusCode.InternalServerError, unrelated), "an unrelated 500 is a token refusal");
        Expect(!ApiService.IsTokenRefusal(HttpStatusCode.InternalServerError, "{\"error\":\"ERR_GET_USER_BY_SUBJECT\"}"),
            "an unknown user is a token refusal");

        Expect(ApiService.IsUnknownUser("{\"error\":\"ERR_GET_USER_BY_SUBJECT\"}"), "an unknown user was not recognized");
        Expect(!ApiService.IsUnknownUser(unrelated), "an unrelated 500 is an unknown user");
        Expect(!ApiService.IsUnknownUser("{\"error\":\"ERR_SSO_INVALID_BEARER\"}"), "a token refusal is an unknown user");
        Console.WriteLine("PASS API answers: token refusals by name and by 401, unknown user, unrelated errors");
    }

    private static void SessionGenerationTests()
    {
        var generation = new SessionGeneration();
        string? state = null;
        var (first, read) = generation.Snapshot(() => state);
        Expect(read == null, "the snapshot did not read the state");
        generation.Check(first);
        generation.WriteIfCurrent(first, () => state = "first user");
        Expect(state == "first user", "a write for the current session was dropped");

        generation.Advance(() => state = null);
        ExpectThrows<SessionChangedException>(() => generation.Check(first), "a capture that outlived its session");
        ExpectThrows<SessionChangedException>(() => generation.WriteIfCurrent(first, () => state = "late answer"), "a late answer");
        Expect(state == null, "a late answer was written into the next session");

        var (second, _) = generation.Snapshot(() => state);
        Expect(second != first, "a new session kept the old generation");
        generation.WriteIfCurrent(second, () => state = "second user");
        Expect(state == "second user", "a write for the new session was dropped");
        Expect(ScreenshotMonitoringService.DescribeError(new SessionChangedException()) == "Account changed · open the scoreboard again",
            "a dropped capture is not described as such");
        Console.WriteLine("PASS captures: an answer or a retry that outlives its session is dropped, the next session is untouched");
    }

    private static void SessionStoreTests(string root)
    {
        var folder = Path.Combine(root, "store");
        var path = Path.Combine(folder, "session.bin");
        var legacyPath = Path.Combine(folder, "owmeta_oauth_token.json");
        var store = new SessionStore(path, legacyPath);

        Expect(store.Load() == null, "an empty folder gave a session");

        var expiry = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);
        var saved = new StoredSession("access-secret-text", "refresh-secret-text", expiry);
        store.Save(saved);
        var loaded = store.Load();
        Expect(loaded == saved, "the saved session did not load back the same");
        var onDisk = File.ReadAllBytes(path);
        foreach (var encoding in new[] { Encoding.UTF8, Encoding.Unicode })
        {
            var text = encoding.GetString(onDisk);
            Expect(!text.Contains("secret-text", StringComparison.Ordinal), "the session file holds the tokens in clear");
        }
        Expect(!File.Exists(path + ".tmp"), "the temporary file was left behind");

        File.WriteAllBytes(path, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
        Expect(store.Load() == null, "a corrupt session file gave a session");
        Expect(File.Exists(path), "a corrupt session file was deleted");
        File.Delete(path);

        File.WriteAllText(legacyPath, "{\"access_token\":\"legacy-access\",\"expires_in\":300,\"refresh_token\":\"legacy-refresh\"}");
        var migrated = store.Load();
        Expect(migrated != null && migrated.AccessToken == "legacy-access" && migrated.RefreshToken == "legacy-refresh",
            "the old token file was not migrated");
        Expect(migrated!.AccessExpiresAtUtc <= DateTime.UtcNow, "a migrated access token does not count as expired");
        Expect(File.Exists(path) && !File.Exists(legacyPath), "migration did not move the session into the protected file");
        Expect(store.Load() == migrated, "the migrated session did not load back from the protected file");

        File.WriteAllText(legacyPath, "{}");
        store.Clear();
        Expect(!File.Exists(path) && !File.Exists(legacyPath), "Clear left a session file behind");
        Expect(store.Load() == null, "a cleared store gave a session");

        // An old token file held open by another program cannot be deleted: the session is still migrated
        File.WriteAllText(legacyPath, "{\"access_token\":\"held-access\",\"expires_in\":300,\"refresh_token\":\"held-refresh\"}");
        using (new FileStream(legacyPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var held = store.Load();
            Expect(held != null && held.RefreshToken == "held-refresh", "an old token file that cannot be deleted lost the session");
            Expect(File.Exists(path), "an old token file that cannot be deleted was not migrated");
            Expect(File.Exists(legacyPath), "the old token file was deleted although it was held open");
        }
        Expect(store.Load()?.RefreshToken == "held-refresh", "the migrated session did not load back after a failed delete");
        Expect(!File.Exists(legacyPath), "an old token file left behind was not deleted by a later load");
        store.Clear();
        Expect(!File.Exists(path) && !File.Exists(legacyPath), "Clear left a session file behind");

        // The protected file cannot be written: its folder is taken by a plain file
        var blocker = Path.Combine(root, "blocked");
        File.WriteAllText(blocker, "");
        var blockedLegacy = Path.Combine(root, "blocked-legacy.json");
        File.WriteAllText(blockedLegacy, "{\"access_token\":\"stuck-access\",\"expires_in\":300,\"refresh_token\":\"stuck-refresh\"}");
        var blockedStore = new SessionStore(Path.Combine(blocker, "session.bin"), blockedLegacy);
        var stuck = blockedStore.Load();
        Expect(stuck != null && stuck.RefreshToken == "stuck-refresh", "an old token file was lost because the protected file could not be written");
        Expect(File.Exists(blockedLegacy), "the old token file was deleted although the protected copy was not written");
        Console.WriteLine("PASS session store: round trip, encrypted on disk, corrupt file kept, old token file migrated even when it cannot be deleted or the protected file cannot be written, left behind file deleted later, clear");
    }

    private static void SessionManagerTests(string root)
    {
        var start = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);
        var expiry = start.AddMinutes(10);

        // Far from expiry: no call to the login server
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            Expect(h.Get() == "a1", "a fresh token was not returned");
            Expect(h.Auth.RefreshCalls == 0, "a fresh token was renewed");
        }
        Console.WriteLine("PASS session: a token far from expiry is used without calling the login server");

        // Inside the renewal window: renewed and saved
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            h.Auth.OnRefresh = refresh => Task.FromResult(Tokens("a2", "r2"));
            h.Clock.Now = expiry.AddMinutes(-1);
            Expect(h.Get() == "a2", "the token was not renewed inside the window");
            Expect(h.Auth.RefreshCalls == 1 && h.Auth.LastRefreshToken == "r1", "the login server was not asked once with the refresh token");
            var stored = h.Store.Load();
            Expect(stored != null && stored.AccessToken == "a2" && stored.RefreshToken == "r2" && stored.AccessExpiresAtUtc == h.Clock.Now.AddSeconds(300),
                "the renewed tokens were not saved");
        }
        Console.WriteLine("PASS session: a token inside the two minute window is renewed and saved");

        // Unreachable inside the window, before expiry: current token, session kept
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            h.Auth.OnRefresh = _ => throw Unreachable();
            h.Clock.Now = expiry.AddMinutes(-1);
            Expect(h.Get() == "a1", "the current token was not used while the login server was unreachable");
            Expect(h.Manager.SignedIn && h.Store.Load() != null, "the session was lost while the login server was unreachable");
            Expect(h.ExpiredCount == 0, "SessionExpired was raised for an unreachable server");
        }
        Console.WriteLine("PASS session: unreachable login server before expiry keeps the current token");

        // Unreachable after expiry: HttpRequestException, session kept
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            h.Auth.OnRefresh = _ => throw Unreachable();
            h.Clock.Now = expiry.AddMinutes(1);
            ExpectThrows<HttpRequestException>(() => h.Get(), "an expired token with an unreachable server");
            Expect(h.Manager.SignedIn, "the session was dropped for an unreachable server");
            Expect(h.Store.Load() != null, "the saved session was deleted for an unreachable server");
            Expect(h.ExpiredCount == 0, "SessionExpired was raised for an unreachable server");
        }
        Console.WriteLine("PASS session: unreachable login server after expiry fails the call but keeps the session");

        // Session ended: UnauthorizedException, cleared, SessionExpired once for several callers
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            h.Auth.OnRefresh = async _ =>
            {
                await release.Task;
                throw new AuthException(AuthFailure.SessionEnded, "Your session has ended.");
            };
            h.Clock.Now = expiry.AddMinutes(1);
            var callers = Enumerable.Range(0, 4).Select(_ => Task.Run(() => h.Manager.GetAccessToken())).ToArray();
            WaitUntil(() => h.Auth.RefreshCalls >= 1, "the login server was never asked");
            release.SetResult();
            foreach (var caller in callers)
            {
                ExpectThrows<UnauthorizedException>(() => caller.GetAwaiter().GetResult(), "a caller of an ended session");
            }
            ExpectThrows<UnauthorizedException>(() => h.Manager.RenewAccessToken("a1").GetAwaiter().GetResult(), "a renewal after the session ended");
            Expect(!h.Manager.SignedIn, "the ended session was kept");
            Expect(h.Store.Load() == null && !File.Exists(h.Path), "the saved session was kept after the session ended");
            Expect(h.ExpiredCount == 1, $"SessionExpired was raised {h.ExpiredCount} times instead of once");
            Expect(h.Auth.RefreshCalls == 1, "the login server was asked again after it ended the session");
        }
        Console.WriteLine("PASS session: an ended session clears everything and raises SessionExpired once");

        // Two renewals of the same refused token: one call to the login server
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            h.Auth.OnRefresh = async _ =>
            {
                await release.Task;
                return Tokens("a2", "r2");
            };
            var first = Task.Run(() => h.Manager.RenewAccessToken("a1"));
            var second = Task.Run(() => h.Manager.RenewAccessToken("a1"));
            WaitUntil(() => h.Auth.RefreshCalls >= 1, "the login server was never asked");
            release.SetResult();
            Expect(first.GetAwaiter().GetResult() == "a2" && second.GetAwaiter().GetResult() == "a2", "concurrent renewals did not share the new token");
            Expect(h.Auth.RefreshCalls == 1, $"concurrent renewals asked the login server {h.Auth.RefreshCalls} times");
        }
        Console.WriteLine("PASS session: concurrent renewals of one refused token call the login server once");

        // Sign out: forgotten at once, session ended on the login server, a failure there does not throw
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            h.Auth.OnEndSession = async _ =>
            {
                await release.Task;
                throw Unreachable();
            };
            var ending = h.Manager.SignOut();
            Expect(!h.Manager.SignedIn, "the session was kept after sign out");
            Expect(!File.Exists(h.Path), "the saved session was kept after sign out");
            ExpectThrows<SignedOutException>(() => h.Get(), "a token after sign out");
            release.SetResult();
            Expect(ending.Wait(TimeSpan.FromSeconds(10)), "ending the session on the login server did not finish");
            Expect(h.Auth.EndedSessions.SequenceEqual(new[] { "r1" }), "the session of the refresh token was not ended");
            Expect(h.ExpiredCount == 0, "sign out raised SessionExpired");
            Expect(h.Manager.SignOut().Wait(TimeSpan.FromSeconds(10)), "signing out twice did not finish");
            Expect(h.Auth.EndedSessions.Count == 1, "signing out twice ended the session twice");
        }
        Console.WriteLine("PASS session: sign out forgets at once, ends this session on the login server, and a failure there does not throw");

        // A renewal in flight while the user signs out: its answer belongs to nobody
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            h.Auth.OnRefresh = async _ =>
            {
                await release.Task;
                return Tokens("old-a2", "old-r2");
            };
            var renewing = Task.Run(() => h.Manager.RenewAccessToken("a1"));
            WaitUntil(() => h.Auth.RefreshCalls >= 1, "the login server was never asked");
            Expect(h.Manager.SignOut().Wait(TimeSpan.FromSeconds(10)), "the sign out did not finish");
            release.SetResult();
            ExpectThrows<SignedOutException>(() => renewing.GetAwaiter().GetResult(), "a renewal that finished after sign out");
            Expect(!h.Manager.SignedIn, "a renewal that finished after sign out signed the user back in");
            Expect(!File.Exists(h.Path), "a renewal that finished after sign out wrote a session file");
            Expect(h.ExpiredCount == 0, "a renewal that finished after sign out raised SessionExpired");
        }
        Console.WriteLine("PASS session: a renewal that finishes after sign out is dropped");

        foreach (var refused in new[] { true, false })
        {
            // A renewal in flight while the user signs out and signs in again: the new session is untouched
            using var h = new Harness(root, start, new StoredSession("a1", "r1", expiry));
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            h.Auth.OnRefresh = async _ =>
            {
                await release.Task;
                if (refused) throw new AuthException(AuthFailure.SessionEnded, "Your session has ended.");
                return Tokens("old-a2", "old-r2");
            };
            var renewing = Task.Run(() => h.Manager.RenewAccessToken("a1"));
            WaitUntil(() => h.Auth.RefreshCalls >= 1, "the login server was never asked");
            Expect(h.Manager.SignOut().Wait(TimeSpan.FromSeconds(10)), "the sign out did not finish");
            h.SignIn(Tokens("b1", "br1"));
            release.SetResult();
            var outcome = refused ? "refused" : "renewed";
            Expect(renewing.GetAwaiter().GetResult() == "b1", $"a renewal {outcome} after a new sign in did not give the new token");
            Expect(h.Manager.SignedIn && h.Get() == "b1", $"a renewal {outcome} after a new sign in changed the new session");
            var stored = h.Store.Load();
            Expect(stored != null && stored.AccessToken == "b1" && stored.RefreshToken == "br1",
                $"a renewal {outcome} after a new sign in changed the saved session");
            Expect(h.ExpiredCount == 0, $"a renewal {outcome} after a new sign in raised SessionExpired");
            Expect(h.Auth.RefreshCalls == 1, "the new session was renewed");
        }
        Console.WriteLine("PASS session: a renewal refused or renewed after a new sign in leaves the new session alone");

        // A hanging or failing login server inside the window: tried again only every 30 seconds while the token is valid
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            h.Auth.OnRefresh = _ => throw Unreachable();
            var failedAt = expiry.AddSeconds(-110);
            h.Clock.Now = failedAt;
            Expect(h.Get() == "a1" && h.Auth.RefreshCalls == 1, "the first call inside the window did not try");
            h.Clock.Now = failedAt.AddSeconds(10);
            Expect(h.Get() == "a1" && h.Auth.RefreshCalls == 1, "a call 10 seconds after a failure tried again");
            h.Clock.Now = failedAt.AddSeconds(29);
            Expect(h.Get() == "a1" && h.Auth.RefreshCalls == 1, "a call 29 seconds after a failure tried again");

            h.Auth.OnRefresh = _ => throw new AuthException(AuthFailure.ServerError, "The login server answered with an error (502).");
            h.Clock.Now = failedAt.AddSeconds(31);
            Expect(h.Get() == "a1" && h.Auth.RefreshCalls == 2, "a call 31 seconds after a failure did not try");
            var serverErrorAt = h.Clock.Now;
            h.Clock.Now = serverErrorAt.AddSeconds(5);
            Expect(h.Get() == "a1" && h.Auth.RefreshCalls == 2, "a call 5 seconds after a server error tried again");

            ExpectThrows<HttpRequestException>(() => h.Manager.RenewAccessToken("a1").GetAwaiter().GetResult(), "a refused token while the login server fails");
            Expect(h.Auth.RefreshCalls == 3, "a token refused by the API was not renewed at once");

            h.Clock.Now = expiry.AddSeconds(1);
            ExpectThrows<HttpRequestException>(() => h.Get(), "an expired token right after a failure");
            Expect(h.Auth.RefreshCalls == 4, "an expired token did not try right after a failure");
            ExpectThrows<HttpRequestException>(() => h.Get(), "an expired token again");
            Expect(h.Auth.RefreshCalls == 5, "an expired token did not try every time");
            Expect(h.Manager.SignedIn && h.ExpiredCount == 0, "failures of the login server ended the session");

            h.Manager.SignOut().Wait(TimeSpan.FromSeconds(10));
            h.Clock.Now = start;
            h.SignIn(Tokens("b1", "br1"));
            h.Clock.Now = start.AddSeconds(300 - 60);
            Expect(h.Get() == "b1" && h.Auth.RefreshCalls == 6, "a new session inherited the pause of the previous one");
        }

        // A capture with a valid token does not wait behind a renewal that hangs
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            h.Auth.OnRefresh = async _ =>
            {
                await release.Task;
                throw Unreachable();
            };
            h.Clock.Now = expiry.AddSeconds(-60);
            var hanging = Task.Run(() => h.Manager.GetAccessToken());
            WaitUntil(() => h.Auth.RefreshCalls >= 1, "the login server was never asked");
            var waiting = h.Manager.GetAccessToken();
            Expect(waiting.Wait(TimeSpan.FromSeconds(5)) && waiting.Result == "a1", "a valid token waited behind a hanging renewal");
            release.SetResult();
            Expect(hanging.GetAwaiter().GetResult() == "a1", "the hanging renewal did not fall back on the valid token");
            Expect(h.Auth.RefreshCalls == 1, "the login server was asked more than once");
        }
        Console.WriteLine("PASS session: a failing or hanging login server is tried again only after 30 seconds while the token is valid, and at once when it expired or was refused");

        // Restore: a saved session is picked up without the login server
        using (var h = new Harness(root, start, new StoredSession("a1", "r1", expiry)))
        {
            Expect(h.Manager.SignedIn, "the saved session was not restored");
            Expect(h.Get() == "a1", "the restored session did not give its token");
            Expect(h.Auth.RefreshCalls == 0 && h.Auth.EndedSessions.Count == 0, "restoring called the login server");
        }
        using (var h = new Harness(root, start, saved: null))
        {
            Expect(!h.Restored && !h.Manager.SignedIn, "an empty store restored a session");
            ExpectThrows<SignedOutException>(() => h.Get(), "a token with nobody signed in");
        }
        Console.WriteLine("PASS session: restore picks up a saved session without the login server");

        // Sign in: saved with an expiry from the clock, then used without renewal
        using (var h = new Harness(root, start, saved: null))
        {
            h.SignIn(Tokens("a5", "r5"));
            var stored = h.Store.Load();
            Expect(stored != null && stored.AccessToken == "a5" && stored.AccessExpiresAtUtc == start.AddSeconds(300), "sign in did not save the session");
            Expect(h.Get() == "a5" && h.Auth.RefreshCalls == 0, "a new sign in was renewed at once");
        }
        Console.WriteLine("PASS session: sign in saves the session with its expiry");
    }

    private static KeycloakConnectOutput Tokens(string access, string refresh) =>
        new() { access_token = access, refresh_token = refresh, expires_in = 300 };

    private static AuthException Unreachable() =>
        new(AuthFailure.Unreachable, "The login server could not be reached.", new HttpRequestException("offline"));

    private static void Expect(bool condition, string failure)
    {
        if (!condition) throw new Exception("Account: " + failure);
    }

    private static void ExpectThrows<T>(Action action, string what) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }
        catch (Exception ex)
        {
            throw new Exception($"Account: {what} threw {ex.GetType().Name} instead of {typeof(T).Name}", ex);
        }
        throw new Exception($"Account: {what} did not throw {typeof(T).Name}");
    }

    private static void WaitUntil(Func<bool> condition, string failure)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new Exception("Account: " + failure);
            Thread.Sleep(5);
        }
    }

    private sealed class FakeClock
    {
        private int reads;
        public DateTime Now { get; set; }
        public int Reads => Volatile.Read(ref reads);

        public DateTime Read()
        {
            Interlocked.Increment(ref reads);
            return Now;
        }
    }

    /// <summary>A login server that is never on the network: every answer comes from the test.</summary>
    private sealed class FakeAuth : KeycloakAuth
    {
        private int refreshCalls;
        public Func<string, Task<KeycloakConnectOutput>> OnRefresh { get; set; } =
            _ => throw new Exception("Account: the login server was asked for a refresh");
        public Func<string, Task> OnEndSession { get; set; } = _ => Task.CompletedTask;
        public int RefreshCalls => Volatile.Read(ref refreshCalls);
        public string? LastRefreshToken { get; private set; }
        public List<string> EndedSessions { get; } = new();

        public FakeAuth() : base("http://127.0.0.1:9") { }

        public override Task<KeycloakConnectOutput> Authenticate(string email, string password) =>
            throw new Exception("Account: the login server was asked for a sign in");

        public override Task<KeycloakConnectOutput> RefreshToken(string refreshToken)
        {
            Interlocked.Increment(ref refreshCalls);
            LastRefreshToken = refreshToken;
            return OnRefresh(refreshToken);
        }

        public override Task EndSession(string refreshToken)
        {
            lock (EndedSessions) EndedSessions.Add(refreshToken);
            return OnEndSession(refreshToken);
        }
    }

    /// <summary>
    /// A manager over a fresh store and a fake login server. Restore and SignIn start a timer whose
    /// first tick reads the clock at once; each step waits for that read before the test moves the
    /// clock, so the tick always sees a token far from expiry and never calls the login server.
    /// The next tick is a minute away, far beyond the length of a test.
    /// </summary>
    private sealed class Harness : IDisposable
    {
        private int expired;
        public FakeClock Clock { get; } = new();
        public FakeAuth Auth { get; } = new();
        public SessionStore Store { get; }
        public SessionManager Manager { get; }
        public string Path { get; }
        public bool Restored { get; }
        public int ExpiredCount => Volatile.Read(ref expired);

        public Harness(string root, DateTime now, StoredSession? saved)
        {
            var folder = System.IO.Path.Combine(root, Guid.NewGuid().ToString("N"));
            Path = System.IO.Path.Combine(folder, "session.bin");
            Store = new SessionStore(Path, System.IO.Path.Combine(folder, "legacy.json"));
            Clock.Now = now;
            Manager = new SessionManager(Auth, Store, Clock.Read);
            Manager.SessionExpired += (_, _) => Interlocked.Increment(ref expired);
            if (saved != null) Store.Save(saved);
            var before = Clock.Reads;
            Restored = Manager.Restore();
            if (Restored) WaitUntil(() => Clock.Reads > before, "the first timer tick never ran");
        }

        public void SignIn(KeycloakConnectOutput tokens)
        {
            var before = Clock.Reads;
            Manager.SignIn(tokens);
            // One read for the expiry, one for the first timer tick
            WaitUntil(() => Clock.Reads >= before + 2, "the first timer tick never ran");
        }

        public string Get() => Manager.GetAccessToken().GetAwaiter().GetResult();

        public void Dispose() => Manager.Dispose();
    }
}
