using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;

namespace Vapor.UI;

public class LocalMessage
{
    public string text { get; set; }
}

public class ScannerRequest
{
    public string id { get; set; }
    public string onion { get; set; }
    public string pubkey { get; set; }
    public string words { get; set; }
}

public partial class MainWindow : Window
{
    private BackendClient _client = new();
    private string _currentOnion = null;
    private DispatcherTimer _pollTimer;
    private Task _daemonStartTask;

    public MainWindow()
    {
        InitializeComponent();
        this.Closed += OnWindowClosed;
        
        // Start daemon silently in the background as soon as app opens
        _daemonStartTask = _client.StartDaemonAsync();

        _pollTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(2)
        };
        _pollTimer.Tick += OnPollTick;
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        _client.StopDaemon();
    }

    private void ShowPage(Control page)
    {
        StartPage.IsVisible = false;
        DashboardPage.IsVisible = false;
        SendPage.IsVisible = false;
        ReceivePage.IsVisible = false;
        SettingsPage.IsVisible = false;
        page.IsVisible = true;
    }

    private async void OnRegisterClick(object? sender, RoutedEventArgs e)
    {
        ErrorText.Text = "Initializing Python Core...";
        try
        {
            // Wait for the background task to complete (or start it if it failed)
            if (_daemonStartTask.IsFaulted || _daemonStartTask.IsCanceled)
            {
                _daemonStartTask = _client.StartDaemonAsync();
            }
            await _daemonStartTask;
            
            ErrorText.Text = "Loading Identity...";
            
            var status = await _client.GetStatusAsync();
            DashOnionText.Text = "Tor ID: " + status.GetProperty("onion").GetString();
            
            var wordsArray = status.GetProperty("words").EnumerateArray().Select(w => w.GetString()).ToArray();
            DashWordsText.Text = "Mnemonic:\n" + string.Join(" ", wordsArray);

            ShowPage(DashboardPage);
            _pollTimer.Start();
        }
        catch (Exception ex)
        {
            ErrorText.Text = "Critical Error: " + ex.Message;
            // Ensure error is visible if it failed during boot
            ShowPage(StartPage);
        }
    }

    private void OnGoToSendClick(object? sender, RoutedEventArgs e)
    {
        ShowPage(SendPage);
    }

    private void OnGoToReceiveClick(object? sender, RoutedEventArgs e)
    {
        ShowPage(ReceivePage);
    }

    private void OnGoToSettingsClick(object? sender, RoutedEventArgs e)
    {
        ShowPage(SettingsPage);
    }

    private void OnBackToDashboardClick(object? sender, RoutedEventArgs e)
    {
        // Cancel the current send context if returning
        SendMessageBox.IsEnabled = false;
        SendDispatchBtn.IsEnabled = false;
        _currentOnion = null;
        SendStatusText.Text = "";
        
        ShowPage(DashboardPage);
    }

    private async void OnSendConnectClick(object? sender, RoutedEventArgs e)
    {
        SendStatusText.Text = "Connecting...";
        try
        {
            var words = SendRecipientBox.Text ?? "";
            // We use the same backend endpoint for Tor handshakes
            var result = await _client.AddContactAsync(words);
            
            _currentOnion = result.GetProperty("onion").GetString();
            SendStatusText.Text = "Connected to: " + _currentOnion;
            
            SendMessageBox.IsEnabled = true;
            SendDispatchBtn.IsEnabled = true;
        }
        catch (Exception ex)
        {
            SendStatusText.Text = "Connection failed: check words.";
        }
    }

    private async void OnSendMessageClick(object? sender, RoutedEventArgs e)
    {
        if (_currentOnion == null || string.IsNullOrWhiteSpace(SendMessageBox.Text)) return;

        try
        {
            await _client.SendMessageAsync(_currentOnion, SendMessageBox.Text);
            SendMessageBox.Text = "";
        }
        catch (Exception ex)
        {
            SendStatusText.Text = "Failed to send: " + ex.Message;
        }
    }

    private async void OnPollTick(object? sender, EventArgs e)
    {
        if (ReceivePage.IsVisible)
        {
            await RefreshScanner();
        }
        if (SendPage.IsVisible && _currentOnion != null)
        {
            // Potentially refresh messages here
        }
    }

    private async Task RefreshScanner()
    {
        try
        {
            var polls = await _client.GetScannerPollsAsync();
            var list = new List<ScannerRequest>();
            foreach (var item in polls.EnumerateArray())
            {
                var wordsArray = item.GetProperty("words").EnumerateArray().Select(w => w.GetString()).ToArray();
                list.Add(new ScannerRequest { 
                    id = item.GetProperty("id").GetString(),
                    onion = item.GetProperty("onion").GetString(),
                    words = string.Join(" ", wordsArray)
                });
            }
            ScannerRequestsList.ItemsSource = list;
        }
        catch { }
    }

    private async void OnAcceptScannerClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string reqId)
        {
            try
            {
                await _client.AcceptScannerAsync(reqId);
                await RefreshScanner();
            }
            catch { }
        }
    }

    private void OnStartScanClick(object? sender, RoutedEventArgs e)
    {
        if (RadarArc.Classes.Contains("scanning"))
        {
            RadarArc.Classes.Remove("scanning");
            StartScanBtn.Content = "START SCAN";
            ScannerStatusLabel.Opacity = 0;
        }
        else
        {
            RadarArc.Classes.Add("scanning");
            StartScanBtn.Content = "STOP SCAN";
            ScannerStatusLabel.Opacity = 1;
        }
    }

    private async void OnRemakeIdentityClick(object? sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Content is StackPanel stack && stack.Children[1] is TextBlock tb)
        {
            if (tb.Text == "ARE YOU SURE? (CLICK AGAIN)")
            {
                try
                {
                    var result = await _client.RemakeIdentityAsync();
                    string onion = (result.TryGetProperty("onion", out var o) ? o.GetString() : "") ?? "";
                    
                    DashOnionText.Text = onion;
                    // Mnemonic is returned as a list
                    if (result.TryGetProperty("words", out var w)) {
                        var words = w.EnumerateArray().Select(x => x.GetString()).ToArray();
                        DashWordsText.Text = string.Join(" ", words);
                    }

                    tb.Text = "REMAKE IDENTITY";
                    ShowPage(DashboardPage);
                }
                catch
                {
                    tb.Text = "REMAKE IDENTITY";
                }
            }
            else
            {
                tb.Text = "ARE YOU SURE? (CLICK AGAIN)";
            }
        }
    }
}