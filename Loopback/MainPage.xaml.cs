using System.ComponentModel;
using Loopback.Models;
using Loopback.ViewModels;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Windows.ApplicationModel.DataTransfer;

namespace Loopback;

public sealed partial class MainPage : Page
{
    private bool _syncingFilter;
    private bool _closeDialogOpen;
    private bool _allowClose;

    public MainPage()
    {
        ViewModel = new MainViewModel();
        InitializeComponent();

        ViewModel.PropertyChanged += ViewModel_PropertyChanged;
        Loaded += MainPage_Loaded;
        Unloaded += MainPage_Unloaded;
        SyncFilterBar();
    }

    public MainViewModel ViewModel { get; }

    public static Visibility BoolToVisibility(bool value) =>
        value ? Visibility.Visible : Visibility.Collapsed;

    private static AppFilter FilterFromItem(SelectorBarItem? item) => item?.Name switch
    {
        "ExemptedFilterItem" => AppFilter.Exempted,
        "NotExemptedFilterItem" => AppFilter.NotExempted,
        _ => AppFilter.All,
    };

    private SelectorBarItem ItemFromFilter(AppFilter filter) => filter switch
    {
        AppFilter.Exempted => ExemptedFilterItem,
        AppFilter.NotExempted => NotExemptedFilterItem,
        _ => AllFilterItem,
    };

    private void FilterBar_SelectionChanged(SelectorBar sender, SelectorBarSelectionChangedEventArgs args)
    {
        if (_syncingFilter || ViewModel is null)
        {
            return;
        }

        AppFilter filter = FilterFromItem(sender.SelectedItem);
        if (ViewModel.Filter != filter)
        {
            ViewModel.Filter = filter;
        }
    }

    private void SyncFilterBar()
    {
        _syncingFilter = true;
        try
        {
            FilterBar.SelectedItem = ItemFromFilter(ViewModel.Filter);
        }
        finally
        {
            _syncingFilter = false;
        }
    }

    private void ViewModel_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.Filter))
        {
            SyncFilterBar();
        }
    }

    private void StatusInfoBar_Closed(InfoBar sender, InfoBarClosedEventArgs args)
    {
        ViewModel.IsStatusOpen = false;
    }

    private void Page_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        // Use the Page viewport size rather than the header Grid's ActualWidth: fixed pixel
        // column widths can keep the header's desired width larger than the viewport after a
        // window shrink, preventing the header from shrinking back.
        const double horizontalPagePadding = 24 * 2;
        const double tableBorderWidth = 1 * 2;
        const double fixedColumnsWidth = 48 + 48;
        double available = e.NewSize.Width - horizontalPagePadding - tableBorderWidth - fixedColumnsWidth;
        if (available > 0)
        {
            ViewModel.Columns.SetAvailableWidth(available);
        }
    }

    private void DisplayColumnSplitter_DragDelta(object sender, DragDeltaEventArgs e)
    {
        ViewModel.Columns.ResizeDisplayNameColumn(e.HorizontalChange);
    }

    private void AppContainerColumnSplitter_DragDelta(object sender, DragDeltaEventArgs e)
    {
        ViewModel.Columns.ResizeAppContainerNameColumn(e.HorizontalChange);
    }

    private void CopyRow_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { DataContext: AppEntry app })
        {
            return;
        }

        try
        {
            var package = new DataPackage();
            package.SetText(app.BuildClipboardText());
            Clipboard.SetContent(package);
            Clipboard.Flush();
            ViewModel.NotifyCopied(app.DisplayName);
        }
        catch (Exception ex)
        {
            ViewModel.NotifyCopyFailed(ex.Message);
        }
    }

    private void MainPage_Loaded(object sender, RoutedEventArgs e)
    {
        App.Window.AppWindow.Closing += AppWindow_Closing;
    }

    private void MainPage_Unloaded(object sender, RoutedEventArgs e)
    {
        App.Window.AppWindow.Closing -= AppWindow_Closing;
    }

    private async void AppWindow_Closing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (_allowClose || !ViewModel.IsDirty || _closeDialogOpen)
        {
            return;
        }

        args.Cancel = true;
        _closeDialogOpen = true;

        try
        {
            var dialog = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = "Unsaved changes",
                Content = "Your loopback exemption changes have not been saved.",
                PrimaryButtonText = "Save and close",
                SecondaryButtonText = "Discard changes",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
            };

            ContentDialogResult result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                ViewModel.SaveCommand.Execute(null);
                if (!ViewModel.IsDirty)
                {
                    _allowClose = true;
                    App.Window.Close();
                }
            }
            else if (result == ContentDialogResult.Secondary)
            {
                _allowClose = true;
                App.Window.Close();
            }
        }
        finally
        {
            _closeDialogOpen = false;
        }
    }
}
