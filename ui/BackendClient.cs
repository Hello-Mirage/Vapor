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
        
        var psi = new ProcessStartInfo
        {
            FileName = "py",
            Arguments = "vapor.py vapor_default_silent",
            WorkingDirectory = rootDir,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            CreateNoWindow = true
        };
        _daemonProcess = Process.Start(psi);

        // Increase timeout to 30 seconds (60 * 500ms) for slow Tor boots
        for (int i = 0; i < 60; i++)
        {
            try
            {
                var response = await _http.GetAsync($"{_baseUrl}/status");
                if (response.IsSuccessStatusCode)
                    return;
            }
            catch { /* ignore and retry */ }
            await Task.Delay(500);
        }
        throw new Exception("Timed out waiting for vapor daemon to start after 30 seconds.");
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
