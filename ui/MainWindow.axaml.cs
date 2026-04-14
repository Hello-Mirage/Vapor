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

public class ContactSidebarItem
{
    public string onion { get; set; }
}

public class ChatMessageDisplay
{
    public string text { get; set; }
    public string time { get; set; }
    public string alignment { get; set; } // "Left" or "Right"
    public string bg { get; set; } // "#1E293B" or "#1AFFFFFF"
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
        ChatPage.IsVisible = false;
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
            await RefreshContactsSidebar();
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
        var words = SendRecipientBox.Text ?? "";
        if (string.IsNullOrWhiteSpace(words)) return;

        ConnectingOverlay.IsVisible = true;
        ConnectingStatus.Text = "Knocking on peer's door...";
        
        try
        {
            var result = await _client.AddContactAsync(words);
            bool accepted = result.TryGetProperty("accepted", out var acc) && acc.GetBoolean();
            
            if (accepted)
            {
                _currentOnion = result.GetProperty("onion").GetString();
                ConnectingStatus.Text = "Connection Established!";
                await Task.Delay(1000);
                
                await RefreshContactsSidebar();
                SwitchToChat(_currentOnion);
            }
            else
            {
                ConnectingStatus.Text = "Handshake rejected or timed out.";
                await Task.Delay(2000);
            }
        }
        catch (Exception ex)
        {
            ConnectingStatus.Text = "Error: " + ex.Message;
            await Task.Delay(2000);
        }
        finally
        {
            ConnectingOverlay.IsVisible = false;
        }
    }

    private void OnCancelConnectingClick(object? sender, RoutedEventArgs e)
    {
        ConnectingOverlay.IsVisible = false;
    }

    private void SwitchToChat(string onion)
    {
        _currentOnion = onion;
        ChatPeerOnion.Text = onion;
        ShowPage(ChatPage);
        _ = RefreshMessages();
    }

    private async Task RefreshContactsSidebar()
    {
        try
        {
            var contacts = await _client.GetContactsAsync();
            var list = new List<ContactSidebarItem>();
            foreach (var c in contacts.EnumerateArray())
            {
                list.Add(new ContactSidebarItem { onion = c.GetProperty("onion").GetString() });
            }
            ContactsSidebarList.ItemsSource = list;
        }
        catch { }
    }

    private void OnSidebarContactChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (ContactsSidebarList.SelectedItem is ContactSidebarItem item)
        {
            SwitchToChat(item.onion);
        }
    }

    private async void OnChatSendClick(object? sender, RoutedEventArgs e)
    {
        if (_currentOnion == null || string.IsNullOrWhiteSpace(ChatInputBox.Text)) return;

        string text = ChatInputBox.Text;
        ChatInputBox.Text = "";
        try
        {
            await _client.SendMessageAsync(_currentOnion, text);
            await RefreshMessages();
        }
        catch { }
    }

    private void OnChatInputKeyDown(object? sender, Avalonia.Input.KeyEventArgs e)
    {
        if (e.Key == Avalonia.Input.Key.Enter)
        {
            OnChatSendClick(null, null);
        }
    }

    private async Task RefreshMessages()
    {
        if (_currentOnion == null || !ChatPage.IsVisible) return;

        try
        {
            var msgs = await _client.GetMessagesAsync(_currentOnion);
            var displayList = new List<ChatMessageDisplay>();
            
            foreach (var m in msgs.EnumerateArray())
            {
                bool isMe = m.GetProperty("direction").GetString() == "sent";
                long ts = m.GetProperty("timestamp").GetInt64();
                var dt = DateTimeOffset.FromUnixTimeMilliseconds(ts).LocalDateTime;

                displayList.Add(new ChatMessageDisplay
                {
                    text = m.GetProperty("text").GetString(),
                    time = dt.ToString("HH:mm"),
                    alignment = isMe ? "Right" : "Left",
                    bg = isMe ? "#1E293B" : "#1AFFFFFF"
                });
            }

            var oldSource = ChatMessagesList.ItemsSource as List<ChatMessageDisplay>;
            if (oldSource == null || oldSource.Count != displayList.Count)
            {
                ChatMessagesList.ItemsSource = displayList;
                ChatScrollViewer.ScrollToEnd();
            }
        }
        catch { }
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
        if (ChatPage.IsVisible)
        {
            await RefreshMessages();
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
                
                // Find the onion from the current scanner list if possible, or just refresh sidebar
                await RefreshContactsSidebar();
                
                // Switch to Chat if we can find which onion it was (optional, but good UX)
                ShowPage(DashboardPage); // Go back to dashboard so they see the contact in sidebar
            }
            catch { }
        }
    }

    private async void OnStartScanClick(object? sender, RoutedEventArgs e)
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
            await RefreshScanner();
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