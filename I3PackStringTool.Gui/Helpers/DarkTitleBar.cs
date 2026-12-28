using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace I3PackStringTool.Gui.Helpers;

internal static class DarkTitleBar
{
    private const int DWMWA_USE_IMMUTABLE_DARK_MODE_BEFORE_20H1 = 19;
    private const int DWMWA_USE_IMMUTABLE_DARK_MODE = 20;
    private const int DWMWA_CAPTION_COLOR = 35;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public static void Apply(Window window)
    {
        IntPtr hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return;

        int useDark = 1;
        if (DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMUTABLE_DARK_MODE, ref useDark, sizeof(int)) != 0)
        {
            _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMUTABLE_DARK_MODE_BEFORE_20H1, ref useDark, sizeof(int));
        }

        // Match dark slate sidebar/header #0B1120 -> COLORREF BGR = 0x0020110B
        int captionColor = 0x0020110B;
        _ = DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, ref captionColor, sizeof(int));
    }
}
