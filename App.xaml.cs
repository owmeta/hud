using Hardcodet.Wpf.TaskbarNotification;
using Owmeta.Authentication;
using Owmeta.Display;
using Owmeta.Services;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Windows;

namespace Owmeta
{
    [SupportedOSPlatform("windows")]
    public partial class App : Application
    {
#if DEBUG
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool AllocConsole();
#endif

        private TaskbarIcon? _notifyIcon;
        private OverlayWindow? _overlayWindow;
        private ApiService? _apiService;
        private KeycloakAuth? _keycloakAuth;
        private ScreenshotMonitoringService? _monitoringService;
        private SessionManager? _sessions;
        private LoginWindow? _loginWindow;
        private System.Windows.Controls.MenuItem? _accountMenuItem;
        private bool _monitoringStarted;
        private bool _exiting;
        private Mutex? _mutex;
        private bool _mutexOwned;
        private const string MutexName = "Global\\OWMETA_HUD_INSTANCE";
        private static string ApiBaseUrl = "https://api.owmeta.io";

#if DEBUG
        public const bool DEV_MODE = true;  // Set this to false to test normal mode while debugging
#else
        public const bool DEV_MODE = false;
#endif

        // CLI test mode
        public static bool AutoTestMode { get; private set; }
        public static int AutoTestIntervalSeconds { get; private set; } = 10;
        public static string? AutoTestDir { get; private set; }
        public static string? OverrideToken { get; private set; }

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            // Parse command-line arguments for settings
            ParseSettingsArgs(e.Args);

            // Check for existing instance
            _mutex = new Mutex(true, MutexName, out bool createdNew);
            _mutexOwned = createdNew;

            if (!createdNew)
            {
                MessageBox.Show("OWMETA HUD is already running.\nCheck your system tray for the icon.",
                    "OWMETA HUD",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
                Current.Shutdown();
                return;
            }

#if DEBUG
            AllocConsole();
#endif
            try
            {
                if (!InitializeServices()) return;
                InitializeTrayIcon();
                InitializeApplication();
            }
            catch (Exception ex)
            {
                Logger.Log($"Application startup failed: {ex.Message}");
                MessageBox.Show("Failed to start application. Please check the logs for details.",
                    "Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                ExitApplication();
            }
        }

        private bool InitializeServices()
        {
            try
            {
                _keycloakAuth = new KeycloakAuth();
                _sessions = new SessionManager(_keycloakAuth, new SessionStore());
                _apiService = new ApiService(ApiBaseUrl, _sessions);
                _sessions.SessionExpired += OnSessionExpired;

                IconUtils.Initialize();
                _overlayWindow = new OverlayWindow(DEV_MODE);
                _overlayWindow.Show();
                _monitoringService = new ScreenshotMonitoringService(_apiService);
                _overlayWindow.SetScreenshotService(_monitoringService);

                _monitoringService.ScreenshotProcessed += (sender, response) =>
                {
                    if (response != null)
                    {
                        _overlayWindow?.OnScreenshotProcessed(sender ?? this, response);
                    }
                };

                _monitoringService.AnalysisStarted += (sender, e) =>
                {
                    _overlayWindow?.OnAnalysisStarted();
                };

                _monitoringService.AnalysisError += (sender, message) =>
                {
                    _overlayWindow?.OnAnalysisError(message);
                };
                return true;
            }
            catch (Exception ex)
            {
                Logger.Log($"Failed to initialize services: {ex.Message}");
                MessageBox.Show("Failed to initialize application. Please check the logs for details.", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                ExitApplication();
                return false;
            }
        }

        private void InitializeTrayIcon()
        {
            try
            {
                _notifyIcon = new TaskbarIcon
                {
                    Icon = new System.Drawing.Icon(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "OWMetaHUD.ico")),
                    ToolTipText = "OWMETA HUD (F2/F3: Toggle)",
                    ContextMenu = new System.Windows.Controls.ContextMenu()
                };
                _notifyIcon.ContextMenu.Items.Add(CreateMenuItem("Swap Suggestions (F2)", () => _overlayWindow?.ToggleVisibility()));
                _notifyIcon.ContextMenu.Items.Add(CreateMenuItem("Team Composition (F3)", () => _overlayWindow?.ToggleCompositionDashboard()));
                var logMenuItem = new System.Windows.Controls.MenuItem { Header = "Open Log" };
                logMenuItem.Click += OpenLog;
                _notifyIcon.ContextMenu.Items.Add(logMenuItem);
                if (CaptureJournal.Enabled)
                {
                    _notifyIcon.ContextMenu.Items.Add(CreateMenuItem("Open Recognition Captures", () => {
                        try {
                            Directory.CreateDirectory(CaptureJournal.Root);
                            Process.Start(new ProcessStartInfo(Path.GetFullPath(CaptureJournal.Root)) { UseShellExecute = true });
                        } catch (Exception ex) { Logger.Log("Cannot open recognition captures: " + ex.Message); }
                    }));
                }
                _notifyIcon.ContextMenu.Items.Add(CreateMenuItem("Settings", () => ShowSettingsWindow()));
                _notifyIcon.ContextMenu.Items.Add(new System.Windows.Controls.Separator());
                _accountMenuItem = CreateMenuItem("Logout", () => OnAccountMenuItem());
                _notifyIcon.ContextMenu.Items.Add(_accountMenuItem);
                RefreshAccountMenuItem();
                _notifyIcon.ContextMenu.Items.Add(CreateMenuItem("Exit", () => ExitApplication()));
            }
            catch (Exception ex)
            {
                Logger.Log($"Failed to initialize tray icon: {ex.Message}");
                MessageBox.Show("Failed to initialize system tray icon.", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private System.Windows.Controls.MenuItem CreateMenuItem(string header, Action action)
        {
            var menuItem = new System.Windows.Controls.MenuItem { Header = header };
            menuItem.Click += (s, e) => action();
            return menuItem;
        }

        private void InitializeApplication()
        {
            if (_apiService!.SignedIn || _sessions!.Restore())
            {
                if (!AppSettings.Instance.WelcomeShown)
                {
                    AppSettings.Instance.WelcomeShown = true;
                    AppSettings.Instance.Save();
                }
                StartServices();
            }
            else
            {
                UpdateTrayTooltip(NotSignedInTooltip);
                ShowLoginWindow();
            }
            RefreshAccountMenuItem();
        }

        private const string NotSignedInTooltip = "OWMETA HUD · Not signed in";

        private void StartServices()
        {
            try
            {
                // Monitoring outlives sign out, so a later sign in in the same run reuses it
                if (!_monitoringStarted)
                {
                    _monitoringService?.StartMonitoring();
                    _monitoringStarted = true;
                }
                UpdateTrayTooltip("OWMETA HUD · Monitoring");
                if (!DEV_MODE)
                {
                    ShowNotification("OWMETA HUD", "Press F2 or use the tray icon to toggle the hud visibility.");
                }
            }
            catch (Exception ex)
            {
                Logger.Log($"Failed to start services: {ex.Message}");
            }
        }

        private void ShowLoginWindow(string? notice = null, bool activate = true)
        {
            if (_loginWindow != null)
            {
                if (activate) _loginWindow.Activate();
                return;
            }

            var window = new LoginWindow(_keycloakAuth!, ApiBaseUrl, notice) { ShowActivated = activate };
            // Still subscribed after Closed: a sign in started before the window was closed signs in
            window.SignedIn += OnSignedIn;
            window.Closed += (_, _) =>
            {
                if (_loginWindow == window) _loginWindow = null;
                RefreshAccountMenuItem();
            };
            _loginWindow = window;
            window.Show();
            RefreshAccountMenuItem();
        }

        private void OnSignedIn(KeycloakConnectOutput tokens)
        {
            // A sign in that completes while the HUD exits would reach disposed services
            if (_exiting) return;
            _sessions!.SignIn(tokens);
            _apiService!.ResetForNewSession();
            RefreshAccountMenuItem();
            StartServices();
            // The window that signed in closes itself; this closes one opened again after it was closed
            _loginWindow?.Close();

            if (!AppSettings.Instance.WelcomeShown)
            {
                AppSettings.Instance.WelcomeShown = true;
                AppSettings.Instance.Save();
                // After the login window has closed, so the notice is not stacked on top of it
                Dispatcher.BeginInvoke(ShowWelcomeMessage);
            }
        }

        private void ShowWelcomeMessage()
        {
            var disclaimerMessage =
                "Welcome to OWMETA HUD!\n\n" +
                "Important Notice:\n" +
                "The hero recommendations and analysis provided by this tool are meant to help you learn and understand the game better. " +
                "They are based on general strategic principles and community knowledge, but should not be taken as absolute rules.\n\n" +
                "Remember:\n" +
                "• Every match is unique and context-dependent\n" +
                "• Personal skill and experience with heroes matter more than theoretical counters\n" +
                "• The suggestions are learning tools, not guaranteed winning strategies\n" +
                "• Use this information to enhance your game understanding, not as strict rules to follow\n\n" +
                "The app is now running in the background.\n" +
                "Press F2 to display the HUD on top of your game to see real-time hero analysis and suggestions.";

            MessageBox.Show(
                disclaimerMessage,
                "OWMETA HUD - Getting Started",
                MessageBoxButton.OK,
                MessageBoxImage.Information
            );
        }

        private void ShowSettingsWindow()
        {
            var settingsWindow = new SettingsWindow();
            if (settingsWindow.ShowDialog() == true)
            {
                _overlayWindow?.RefreshDisplay();
            }
        }

        private void OpenLog(object? sender, EventArgs e)
        {
            try
            {
                string logPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "OwmetaHUD.log");
                if (File.Exists(logPath))
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = logPath,
                        UseShellExecute = true
                    });
                }
                else
                {
                    MessageBox.Show("Log file not found.", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
            catch (Exception ex)
            {
                Logger.Log($"Error opening log file: {ex.Message}");
                MessageBox.Show($"Failed to open log file: {ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void OnAccountMenuItem()
        {
            if (_apiService == null || OverrideToken != null) return;
            if (_apiService.SignedIn) Logout();
            else ShowLoginWindow();
        }

        // The override token is not a session: there is nothing to sign in to or out of
        private void RefreshAccountMenuItem()
        {
            if (_accountMenuItem == null) return;
            if (OverrideToken != null)
            {
                _accountMenuItem.Visibility = Visibility.Collapsed;
                return;
            }
            _accountMenuItem.Header = _apiService?.SignedIn == true ? "Logout" : "Sign in…";
        }

        private void Logout()
        {
            try
            {
                _ = _sessions!.SignOut();
                _apiService!.ResetForNewSession();
                // The next person at this PC should not find the previous account in the window
                AppSettings.Instance.LastEmail = null;
                AppSettings.Instance.Save();
                UpdateTrayTooltip(NotSignedInTooltip);
                ShowNotification("OWMETA HUD", "Signed out.");
                RefreshAccountMenuItem();
                ShowLoginWindow();
            }
            catch (Exception ex)
            {
                Logger.Log($"Error during sign out: {ex.Message}");
            }
        }

        private void OnSessionExpired(object? sender, EventArgs e)
        {
            Logger.Log("Session ended by the login server, asking for a new sign in");
            Dispatcher.BeginInvoke(() =>
            {
                // Signed in again before this ran: the notice is out of date
                if (_apiService?.SignedIn == true) return;
                UpdateTrayTooltip(NotSignedInTooltip);
                ShowNotification("OWMETA HUD", "Your session ended. Sign in again from the tray icon.");
                RefreshAccountMenuItem();
                // Not activated: a running game keeps the focus
                ShowLoginWindow("Your session ended. Sign in again.", activate: false);
            });
        }

        private void ExitApplication()
        {
            _monitoringService?.Dispose();
            CloseSessionObjects();
            Current.Shutdown();
        }

        private void CloseSessionObjects()
        {
            _exiting = true;
            if (_sessions != null)
            {
                _sessions.SessionExpired -= OnSessionExpired;
                _sessions.Dispose();
            }
            _apiService?.Dispose();
            if (_loginWindow != null)
            {
                var window = _loginWindow;
                _loginWindow = null;
                window.SignedIn -= OnSignedIn;
                window.Close();
            }
        }

        private void UpdateTrayTooltip(string message)
        {
            if (_notifyIcon != null)
            {
                _notifyIcon.ToolTipText = message;
            }
        }

        private void ShowNotification(string title, string message)
        {
            _notifyIcon?.ShowBalloonTip(title, message, BalloonIcon.Info);
        }

        protected override void OnExit(ExitEventArgs e)
        {
            _notifyIcon?.Dispose();
            CloseSessionObjects();
            if (_mutexOwned)
            {
                _mutex?.ReleaseMutex();
            }
            _mutex?.Dispose();
            base.OnExit(e);
        }

        private void ParseSettingsArgs(string[] args)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i].StartsWith("--min-score-f2=", StringComparison.OrdinalIgnoreCase))
                {
                    if (int.TryParse(args[i].Substring("--min-score-f2=".Length), out int value))
                    {
                        AppSettings.Instance.MinScoreF2 = value;
                        AppSettings.Instance.Save();
                    }
                }
                else if (args[i].StartsWith("--min-score-f3=", StringComparison.OrdinalIgnoreCase))
                {
                    if (int.TryParse(args[i].Substring("--min-score-f3=".Length), out int value))
                    {
                        AppSettings.Instance.MinScoreF3 = value;
                        AppSettings.Instance.Save();
                    }
                }
                else if (args[i].StartsWith("--api-url=", StringComparison.OrdinalIgnoreCase))
                {
                    ApiBaseUrl = args[i].Substring("--api-url=".Length);
                    Logger.Log($"API URL overridden to: {ApiBaseUrl}");
                }
                else if (args[i] == "--api-url" && i + 1 < args.Length)
                {
                    ApiBaseUrl = args[++i];
                    Logger.Log($"API URL overridden to: {ApiBaseUrl}");
                }
                else if (args[i] == "--auto-test")
                {
                    AutoTestMode = true;
                    Logger.Log("Auto-test mode enabled");
                }
                else if (args[i].StartsWith("--interval=", StringComparison.OrdinalIgnoreCase))
                {
                    if (int.TryParse(args[i].Substring("--interval=".Length), out int value))
                    {
                        AutoTestIntervalSeconds = value;
                    }
                }
                else if (args[i] == "--interval" && i + 1 < args.Length)
                {
                    if (int.TryParse(args[++i], out int value))
                    {
                        AutoTestIntervalSeconds = value;
                    }
                }
                else if (args[i].StartsWith("--dir=", StringComparison.OrdinalIgnoreCase))
                {
                    AutoTestDir = args[i].Substring("--dir=".Length);
                }
                else if (args[i] == "--dir" && i + 1 < args.Length)
                {
                    AutoTestDir = args[++i];
                }
                else if (args[i].StartsWith("--token=", StringComparison.OrdinalIgnoreCase))
                {
                    OverrideToken = args[i].Substring("--token=".Length);
                    Logger.Log("Using custom override token");
                }
                else if (args[i] == "--token" && i + 1 < args.Length)
                {
                    OverrideToken = args[++i];
                    Logger.Log("Using custom override token");
                }
            }
        }
    }
}
