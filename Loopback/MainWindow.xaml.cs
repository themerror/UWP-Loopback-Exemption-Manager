using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Windows.Graphics;
using Windows.Win32;
using Windows.Win32.Foundation;

namespace Loopback;

public sealed partial class MainWindow : Window
{
    private const double DefaultWidthDip = 1120;
    private const double DefaultHeightDip = 720;

    public MainWindow()
    {
        InitializeComponent();

        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.SetIcon("Assets/AppIcon.ico");

        ResizeToDefaultSize();
        RootFrame.Navigate(typeof(MainPage));
    }

    private void ResizeToDefaultSize()
    {
        IntPtr hwnd = Win32Interop.GetWindowFromWindowId(AppWindow.Id);
        double scale = PInvoke.GetDpiForWindow(new HWND(hwnd)) / 96.0;
        AppWindow.Resize(new SizeInt32(
            (int)Math.Round(DefaultWidthDip * scale),
            (int)Math.Round(DefaultHeightDip * scale)));
    }
}
