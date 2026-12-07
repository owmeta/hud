using Owmeta.Authentication;
using Owmeta.Services;
using System.Diagnostics;
using System.Net.Http;
using System.Text;
using System.Windows;
using System.Windows.Media;
using System.Windows.Navigation;

namespace Owmeta
{
    /// <summary>
    /// Sign in, with the ways back in when it does not work: a forgotten password, an email that was
    /// never verified, no account yet. The password is only ever sent to the login server.
    /// </summary>
    public partial class LoginWindow : Window
    {
        private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };

        private readonly KeycloakAuth auth;
        private readonly string apiBaseUrl;
        private bool busy;
        private bool closed;
        private bool initialFocusSet;
        // The address the last sign in was tried with, for the verification email
        private string attemptedEmail = "";

        /// <summary>
        /// Raised once, with the tokens of a successful sign in. The window then closes. It is raised
        /// also when the window was closed while the sign in was on its way: the user asked for it.
        /// </summary>
        public event Action<KeycloakConnectOutput>? SignedIn;

        /// <param name="notice">Why the window is here, when it is not the first sign in.</param>
        public LoginWindow(KeycloakAuth auth, string apiBaseUrl, string? notice = null)
        {
            InitializeComponent();
            this.auth = auth;
            this.apiBaseUrl = apiBaseUrl.TrimEnd('/');

            if (!string.IsNullOrEmpty(notice)) txtNotice.Text = notice;
            txtEmail.Text = AppSettings.Instance.LastEmail ?? "";
            // Keyboard focus can activate the window, so a window shown without activation, during a
            // game, waits for the user to bring it forward
            Loaded += (_, _) =>
            {
                if (IsActive) SetInitialFocus();
            };
            Activated += (_, _) =>
            {
                if (IsLoaded) SetInitialFocus();
            };
            Closed += (_, _) => closed = true;
        }

        private void SetInitialFocus()
        {
            if (initialFocusSet) return;
            initialFocusSet = true;
            if (txtEmail.Text.Length == 0) txtEmail.Focus();
            else txtPassword.Focus();
        }

        private string Password => chkShowPassword.IsChecked == true ? txtPasswordUnmasked.Text : txtPassword.Password;

        private async void SignIn_Click(object sender, RoutedEventArgs e)
        {
            if (busy) return;

            var email = txtEmail.Text.Trim();
            var password = Password;
            if (email.Length == 0 || password.Length == 0)
            {
                ShowStatus("Enter your email and your password.", error: true);
                return;
            }

            SetBusy(true);
            btnResend.Visibility = Visibility.Collapsed;
            attemptedEmail = email;
            try
            {
                var tokens = await auth.Authenticate(email, password);
                AppSettings.Instance.LastEmail = email;
                AppSettings.Instance.Save();
                ClearPassword();
                SignedIn?.Invoke(tokens);
                if (!closed) Close();
            }
            catch (AuthException ex)
            {
                Logger.Log($"Sign in failed: {ex.Failure}");
                switch (ex.Failure)
                {
                    case AuthFailure.NotVerified:
                        ShowStatus("Your email is not verified yet. Open the link in the email we sent you, then sign in. You can ask for a new email below.", error: true);
                        btnResend.Visibility = Visibility.Visible;
                        break;
                    case AuthFailure.WrongCredentials:
                        ShowStatus(ex.Message, error: true);
                        ClearPassword();
                        break;
                    case AuthFailure.Unreachable:
                        ShowStatus("The login server could not be reached. Check your connection and try again.", error: true);
                        break;
                    default:
                        ShowStatus("Signing in did not work this time. Try again in a moment.", error: true);
                        break;
                }
            }
            catch (Exception ex)
            {
                // An async void handler: anything that escapes here would end the HUD
                Logger.Log($"Sign in failed: {ex.GetType().Name}: {ex.Message}");
                ShowStatus("Signing in did not work this time. Try again in a moment.", error: true);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void Resend_Click(object sender, RoutedEventArgs e)
        {
            if (busy || attemptedEmail.Length == 0) return;

            SetBusy(true);
            try
            {
                var body = Newtonsoft.Json.JsonConvert.SerializeObject(new { email = attemptedEmail });
                using var content = new StringContent(body, Encoding.UTF8, "application/json");
                using var response = await Http.PostAsync($"{apiBaseUrl}/user/resend-email", content);
                if (!response.IsSuccessStatusCode)
                {
                    Logger.Log($"Verification email not sent: {response.StatusCode}");
                    ShowStatus("The email could not be sent. Try again in a moment.", error: true);
                    return;
                }
                btnResend.Visibility = Visibility.Collapsed;
                ShowStatus($"Sent to {attemptedEmail}. Open the link in the email, then sign in here. It can take a minute, and it may be in your spam folder.", error: false);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                Logger.Log($"Verification email not sent: {ex.Message}");
                ShowStatus("The server could not be reached. Check your connection and try again.", error: true);
            }
            catch (Exception ex)
            {
                // An async void handler: anything that escapes here would end the HUD
                Logger.Log($"Verification email not sent: {ex.GetType().Name}: {ex.Message}");
                ShowStatus("Sending the email did not work this time. Try again in a moment.", error: true);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private void SetBusy(bool value)
        {
            busy = value;
            btnSignIn.IsEnabled = !value;
            btnResend.IsEnabled = !value;
            btnSignIn.Content = value ? "One moment…" : "Sign in";
        }

        private void ShowStatus(string message, bool error)
        {
            txtStatus.Text = message;
            txtStatus.Foreground = (Brush)FindResource(error ? "Bad" : "Good");
            txtStatus.Visibility = Visibility.Visible;
        }

        // A wrong password does not stay in the box, least of all in clear text
        private void ClearPassword()
        {
            txtPassword.Clear();
            txtPasswordUnmasked.Clear();
            if (chkShowPassword.IsChecked == true) txtPasswordUnmasked.Focus();
            else txtPassword.Focus();
        }

        private void ShowPassword_Changed(object sender, RoutedEventArgs e)
        {
            if (chkShowPassword.IsChecked == true)
            {
                txtPasswordUnmasked.Text = txtPassword.Password;
                txtPassword.Visibility = Visibility.Collapsed;
                txtPasswordUnmasked.Visibility = Visibility.Visible;
                txtPasswordUnmasked.Focus();
                txtPasswordUnmasked.CaretIndex = txtPasswordUnmasked.Text.Length;
            }
            else
            {
                txtPassword.Password = txtPasswordUnmasked.Text;
                txtPasswordUnmasked.Clear();
                txtPasswordUnmasked.Visibility = Visibility.Collapsed;
                txtPassword.Visibility = Visibility.Visible;
                txtPassword.Focus();
            }
        }

        private void Link_RequestNavigate(object sender, RequestNavigateEventArgs e)
        {
            OpenInBrowser(e.Uri.AbsoluteUri);
            e.Handled = true;
        }

        /// <summary>Opens a page of the website in the user's own browser.</summary>
        public static void OpenInBrowser(string url)
        {
            try
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                Logger.Log($"Could not open {url}: {ex.Message}");
            }
        }
    }
}
