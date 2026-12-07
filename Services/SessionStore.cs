using Newtonsoft.Json;
using Owmeta.Authentication;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Owmeta.Services
{
    /// <summary>The signed in session. The expiry is a point in time, so it stays right across restarts.</summary>
    public sealed record StoredSession(string AccessToken, string RefreshToken, DateTime AccessExpiresAtUtc)
    {
        public static StoredSession From(KeycloakConnectOutput tokens, DateTime nowUtc) =>
            new(tokens.access_token ?? "", tokens.refresh_token ?? "", nowUtc.AddSeconds(tokens.expires_in));
    }

    /// <summary>
    /// Keeps the session between runs, in the user's profile and encrypted for that Windows user.
    /// The refresh token in it does not expire on its own, so a readable copy would be a lasting login
    /// for whoever finds it.
    /// </summary>
    public class SessionStore
    {
        // Ties the encrypted file to this use, on top of the Windows user
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("OWMetaHUD.session.v1");

        private readonly string path;
        private readonly string? legacyPath;

        public static string DefaultPath => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "OWMetaHUD", "session.bin");

        /// <summary>Where earlier versions kept the tokens, as plain text next to the executable.</summary>
        public static string LegacyPath => Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "owmeta_oauth_token.json");

        public SessionStore(string? path = null, string? legacyPath = null)
        {
            this.path = path ?? DefaultPath;
            this.legacyPath = legacyPath ?? (path == null ? LegacyPath : null);
        }

        /// <summary>
        /// The saved session, or null when there is none that can be read. The protected file is never
        /// deleted here: a file that cannot be read right now may be readable at the next start.
        /// </summary>
        public StoredSession? Load()
        {
            try
            {
                if (File.Exists(path))
                {
                    var json = Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, DataProtectionScope.CurrentUser));
                    var session = JsonConvert.DeserializeObject<StoredSession>(json);
                    if (string.IsNullOrEmpty(session?.RefreshToken)) return null;
                    // An old token file whose delete failed at migration still holds a plain text login
                    if (legacyPath != null && File.Exists(legacyPath)) DeleteLegacy();
                    return session;
                }
                return MigrateLegacy();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
            {
                Logger.Log($"Saved session could not be read: {ex.Message}");
                return null;
            }
        }

        // Moves a plain text session from an earlier version into the protected file
        private StoredSession? MigrateLegacy()
        {
            if (legacyPath == null || !File.Exists(legacyPath)) return null;

            var tokens = KeycloakAuth.ParseTokens(File.ReadAllText(legacyPath));
            if (tokens == null) return null;
            // When the old access token was issued is not known: it counts as expired and gets refreshed
            var session = new StoredSession(tokens.access_token!, tokens.refresh_token!, DateTime.MinValue);
            try
            {
                Save(session);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
            {
                // The old file stays as the only copy, and the session works for this run
                Logger.Log($"Saved session could not be moved to the protected store: {ex.GetType().Name}");
                return session;
            }
            if (DeleteLegacy()) Logger.Log("Saved session moved to the protected store");
            return session;
        }

        private bool DeleteLegacy()
        {
            try
            {
                File.Delete(legacyPath!);
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // The protected copy is written: the session works, only the old file stays behind
                Logger.Log($"Old token file could not be deleted: {ex.GetType().Name}");
                return false;
            }
        }

        public void Save(StoredSession session)
        {
            var directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);

            var data = ProtectedData.Protect(Encoding.UTF8.GetBytes(JsonConvert.SerializeObject(session)), Entropy, DataProtectionScope.CurrentUser);
            // Written beside the file and moved over it, so a crash never leaves half a session
            var temporary = path + ".tmp";
            using (var file = new FileStream(temporary, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                file.Write(data);
                // On the disk before the move, or a power cut could leave an empty file in its place
                file.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite: true);
        }

        public void Clear()
        {
            foreach (var file in new[] { path, legacyPath })
            {
                try
                {
                    if (file != null && File.Exists(file)) File.Delete(file);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Logger.Log($"Saved session could not be deleted: {ex.Message}");
                }
            }
        }
    }
}
