using Owmeta.Authentication;
using System.Net.Http;

namespace Owmeta.Services
{
    /// <summary>
    /// Owns the signed in session: restores it at start, keeps its access token fresh and ends it.
    /// One rule runs through it: only the login server saying the session is over ends the session.
    /// A network that is down, a slow server or a file that cannot be written never signs anyone out.
    /// </summary>
    public class SessionManager : IDisposable
    {
        // The access token is renewed this long before it expires
        private static readonly TimeSpan RenewAhead = TimeSpan.FromMinutes(2);
        private static readonly TimeSpan CheckEvery = TimeSpan.FromMinutes(1);

        private readonly KeycloakAuth auth;
        private readonly SessionStore store;
        private readonly Func<DateTime> utcNow;
        private readonly object sync = new();
        // Every change of the session goes through this lock, memory then file, one change at a time.
        // So the file always ends as the session in memory, while readers only take sync and never
        // wait for the disk.
        private readonly object writeLock = new();
        private readonly object timerLock = new();
        private readonly SemaphoreSlim refreshGate = new(1, 1);
        private StoredSession? session;
        private Timer? timer;
        private bool expiredFired;
        private volatile bool disposed;

        /// <summary>The login server ended the session: the user has to sign in again.</summary>
        public event EventHandler? SessionExpired;

        public SessionManager(KeycloakAuth auth, SessionStore store, Func<DateTime>? utcNow = null)
        {
            this.auth = auth;
            this.store = store;
            this.utcNow = utcNow ?? (() => DateTime.UtcNow);
        }

        public bool SignedIn
        {
            get { lock (sync) return session != null; }
        }

        /// <summary>Picks up the session saved by an earlier run. Needs no network.</summary>
        public bool Restore()
        {
            var saved = store.Load();
            if (saved == null) return false;
            lock (sync)
            {
                session = saved;
                expiredFired = false;
            }
            StartTimer();
            return true;
        }

        /// <summary>Starts a session from the tokens of a successful sign in.</summary>
        public void SignIn(KeycloakConnectOutput tokens)
        {
            Keep(StoredSession.From(tokens, utcNow()));
            lock (sync) expiredFired = false;
            StartTimer();
        }

        /// <summary>
        /// Forgets the session here at once and ends it on the login server in the background, so
        /// signing out never waits for the network.
        /// </summary>
        public Task SignOut()
        {
            StopTimer();
            string? refreshToken;
            lock (writeLock)
            {
                lock (sync)
                {
                    refreshToken = session?.RefreshToken;
                    session = null;
                }
                store.Clear();
            }
            if (string.IsNullOrEmpty(refreshToken)) return Task.CompletedTask;
            return Task.Run(async () =>
            {
                try
                {
                    await auth.Revoke(refreshToken);
                }
                catch (AuthException ex)
                {
                    Logger.Log($"Session not ended on the login server: {ex.Message}");
                }
            });
        }

        /// <summary>
        /// An access token to call the API with, renewed first when it is about to expire.
        /// Throws SignedOutException when nobody is signed in, UnauthorizedException when the session
        /// is over, and HttpRequestException when the token has expired and cannot be renewed right now.
        /// </summary>
        public async Task<string> GetAccessToken()
        {
            StoredSession? current;
            lock (sync) current = session;
            if (current == null) throw new SignedOutException();
            if (utcNow() + RenewAhead < current.AccessExpiresAtUtc) return current.AccessToken;

            return await Renew(current.AccessToken, mustBeNew: utcNow() >= current.AccessExpiresAtUtc);
        }

        /// <summary>The API refused this token: gets another one, or says why there is none.</summary>
        public Task<string> RenewAccessToken(string refusedToken) => Renew(refusedToken, mustBeNew: true);

        private async Task<string> Renew(string staleToken, bool mustBeNew)
        {
            await refreshGate.WaitAsync();
            try
            {
                StoredSession? current;
                lock (sync) current = session;
                if (current == null) throw new UnauthorizedException("Session expired - please login again");
                // Another caller renewed it while this one waited
                if (current.AccessToken != staleToken) return current.AccessToken;

                KeycloakConnectOutput tokens;
                try
                {
                    tokens = await auth.RefreshToken(current.RefreshToken);
                }
                catch (AuthException ex) when (ex.Failure == AuthFailure.SessionEnded)
                {
                    // The answer may be about a session signed out while the refresh was on its way
                    if (!EndIfCurrent(current, out var fire)) return Superseded();
                    Logger.Log("The login server ended the session");
                    if (fire) FireExpired();
                    throw new UnauthorizedException("Session expired - please login again");
                }
                catch (AuthException ex)
                {
                    Logger.Log($"Token not renewed, the session is kept: {ex.Message}");
                    lock (sync)
                    {
                        if (!ReferenceEquals(session, current)) return Superseded();
                    }
                    // The current token still has a little time left: use it
                    if (!mustBeNew) return current.AccessToken;
                    throw new HttpRequestException("The login server could not be reached", ex);
                }

                var renewed = StoredSession.From(tokens, utcNow());
                return KeepIfCurrent(current, renewed) ? renewed.AccessToken : Superseded();
            }
            finally
            {
                refreshGate.Release();
            }
        }

        private void Keep(StoredSession next)
        {
            lock (writeLock)
            {
                lock (sync) session = next;
                Save(next);
            }
        }

        /// <summary>Replaces the session only when it is still the one the renewal started from.</summary>
        private bool KeepIfCurrent(StoredSession expected, StoredSession next)
        {
            lock (writeLock)
            {
                lock (sync)
                {
                    if (!ReferenceEquals(session, expected)) return false;
                    session = next;
                }
                Save(next);
                return true;
            }
        }

        /// <summary>
        /// Ends the session only when it is still the one the login server refused. Whether to raise
        /// SessionExpired is decided in the same step, so it is raised once.
        /// </summary>
        private bool EndIfCurrent(StoredSession expected, out bool fire)
        {
            lock (writeLock)
            {
                lock (sync)
                {
                    fire = false;
                    if (!ReferenceEquals(session, expected)) return false;
                    session = null;
                    fire = !expiredFired;
                    expiredFired = true;
                }
                store.Clear();
                return true;
            }
        }

        // The session this renewal was for is gone: the answer belongs to nobody
        private string Superseded()
        {
            lock (sync)
            {
                if (session == null) throw new SignedOutException();
                return session.AccessToken;
            }
        }

        private void Save(StoredSession next)
        {
            try
            {
                store.Save(next);
            }
            catch (Exception ex)
            {
                // The session still works until the HUD closes
                Logger.Log($"Session not saved: {ex.Message}");
            }
        }

        private void FireExpired()
        {
            lock (timerLock)
            {
                // A sign in that slipped in since keeps its own timer
                if (!SignedIn) StopTimerLocked();
            }
            if (disposed) return;
            SessionExpired?.Invoke(this, EventArgs.Empty);
        }

        private void StartTimer()
        {
            lock (timerLock)
            {
                StopTimerLocked();
                if (disposed) return;
                timer = new Timer(_ => _ = Task.Run(KeepFresh), null, TimeSpan.Zero, CheckEvery);
            }
        }

        private void StopTimer()
        {
            lock (timerLock) StopTimerLocked();
        }

        private void StopTimerLocked()
        {
            timer?.Dispose();
            timer = null;
        }

        // Renews the token in the background, so a capture rarely has to wait for it
        private async Task KeepFresh()
        {
            if (disposed) return;
            try
            {
                await GetAccessToken();
            }
            catch (Exception ex) when (ex is UnauthorizedException or HttpRequestException or ObjectDisposedException)
            {
                // Already handled: an ended session fired SessionExpired, anything else is tried again
            }
        }

        /// <summary>
        /// Stops the timer. A tick already running may still finish its renewal, which only keeps a
        /// valid session; it raises no event and starts no timer any more.
        /// </summary>
        public void Dispose()
        {
            lock (timerLock)
            {
                if (disposed) return;
                disposed = true;
                StopTimerLocked();
            }
        }
    }
}
