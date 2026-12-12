using System;
using System.Linq;
using System.Windows;

namespace FrostCompose.App;

public partial class App : Application
{
    public static bool IsDevMode { get; private set; } = HasDevModeFlag(Environment.GetCommandLineArgs());

    protected override void OnStartup(StartupEventArgs e)
    {
        if (HasDevModeFlag(e.Args))
        {
            IsDevMode = true;
        }
        base.OnStartup(e);
    }

    public static bool HasDevModeFlag(string[]? args) =>
        args is not null && args.Any(a => string.Equals(a?.Trim(), "--dev-mode", StringComparison.OrdinalIgnoreCase));
}
