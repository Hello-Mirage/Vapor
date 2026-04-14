using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace Vapor.UI;

public class BackendClient
{
    private Process _daemonProcess;
    private readonly HttpClient _http = new();
    private readonly string _baseUrl = "http://127.0.0.1:8080/api";

    public async Task StartDaemonAsync()
    {
        // Search up for the root directory where vapor.py lives
        var currentDir = new System.IO.DirectoryInfo(AppContext.BaseDirectory);
        string rootDir = null;
        while (currentDir != null)
        {
            if (System.IO.File.Exists(System.IO.Path.Combine(currentDir.FullName, "vapor.py")))
            {
                rootDir = currentDir.FullName;
                break;
            }
            currentDir = currentDir.Parent;
        }

        if (rootDir == null)
            throw new Exception("Could not find 'vapor.py' in any parent directory.");
        
        // Try different python commands in order of preference
        string[] pythonCommands = { "py", "python", "python3" };
        string lastError = "";

        // Default: use dev mode if we are in debug or if requested
        bool useDevMode = true; 
        string args = $"-u vapor.py vapor_default_silent --port 8080 --tor-port 9054";
        if (useDevMode) args += " --dev";

        foreach (var cmd in pythonCommands)
        {
            var psi = new ProcessStartInfo
            {
                FileName = cmd,
                Arguments = args, 
                WorkingDirectory = rootDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            try
            {
                _daemonProcess = Process.Start(psi);
                if (_daemonProcess == null) continue;

                var errorBuilder = new StringBuilder();
                _daemonProcess.ErrorDataReceived += (s, e) => { if (e.Data != null) errorBuilder.AppendLine(e.Data); };
                _daemonProcess.BeginErrorReadLine();

                // Poll for status
                bool success = false;
                for (int i = 0; i < 40; i++) // 20 seconds
                {
                    try
                    {
                        var response = await _http.GetAsync($"{_baseUrl}/status");
                        if (response.IsSuccessStatusCode)
                        {
                            success = true;
                            break;
                        }
                    }
                    catch { }
                    await Task.Delay(500);
                }

                if (success) return;

                // If we got here, this command didn't work. Kill and try next.
                lastError = errorBuilder.ToString();
                StopDaemon();
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }
        }

        throw new Exception($"Failed to start Python daemon.\n\nCommand log:\n{lastError}\n\nEnsure Python and libraries (aiohttp, stem, pynacl) are installed.");
    }

    public void StopDaemon()
    {
        try 
        { 
            _http.PostAsync($"{_baseUrl}/shutdown", null).Wait(1000); 
            if (_daemonProcess != null && !_daemonProcess.HasExited)
            {
                // Give it up to 2 seconds to finish committing to disk
                _daemonProcess.WaitForExit(2000);
            }
        } 
        catch {}

        if (_daemonProcess != null && !_daemonProcess.HasExited)
        {
            _daemonProcess.Kill();
        }
    }

    public async Task<JsonElement> GetStatusAsync()
    {
        var response = await _http.GetStringAsync($"{_baseUrl}/status");
        return JsonSerializer.Deserialize<JsonElement>(response);
    }

    public async Task<JsonElement> GetContactsAsync()
    {
        var response = await _http.GetStringAsync($"{_baseUrl}/contacts");
        return JsonSerializer.Deserialize<JsonElement>(response);
    }
    
    public async Task<JsonElement> AddContactAsync(string words)
    {
        var content = new StringContent(JsonSerializer.Serialize(new { words }), Encoding.UTF8, "application/json");
        var response = await _http.PostAsync($"{_baseUrl}/contact/add", content);
        var json = await response.Content.ReadAsStringAsync();
        return JsonSerializer.Deserialize<JsonElement>(json);
    }

    public async Task<JsonElement> SendMessageAsync(string onion, string text)
    {
        var payload = new { onion, text };
        var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
        var response = await _http.PostAsync($"{_baseUrl}/message/send", content);
        var json = await response.Content.ReadAsStringAsync();
        return JsonSerializer.Deserialize<JsonElement>(json);
    }

    public async Task<JsonElement> GetMessagesAsync(string onion)
    {
        var response = await _http.GetStringAsync($"{_baseUrl}/messages/{onion}");
        return JsonSerializer.Deserialize<JsonElement>(response);
    }

    public async Task<JsonElement> GetScannerPollsAsync()
    {
        var response = await _http.GetStringAsync($"{_baseUrl}/scanner/polls");
        return JsonSerializer.Deserialize<JsonElement>(response);
    }

    public async Task AcceptScannerAsync(string reqId)
    {
        var payload = new { id = reqId };
        var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
        await _http.PostAsync($"{_baseUrl}/scanner/accept", content);
    }

    public async Task RejectScannerAsync(string reqId)
    {
        var payload = new { id = reqId };
        var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
        await _http.PostAsync($"{_baseUrl}/scanner/reject", content);
    }

    public async Task<JsonElement> RemakeIdentityAsync()
    {
        var response = await _http.PostAsync($"{_baseUrl}/identity/remake", null);
        var json = await response.Content.ReadAsStringAsync();
        return JsonSerializer.Deserialize<JsonElement>(json);
    }
}
