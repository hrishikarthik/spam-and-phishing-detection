// Options page JavaScript for Phishing Detection System

// Load saved options when page loads
document.addEventListener('DOMContentLoaded', function() {
    loadOptions();
});

// Load options from storage
function loadOptions() {
    chrome.storage.sync.get({
        securityLevel: 'medium',
        notifications: true,
        apiEnabled: false,
        apiKey: '',
        whitelist: ''
    }, function(items) {
        document.getElementById('securityLevel').value = items.securityLevel;
        document.getElementById('notifications').checked = items.notifications;
        document.getElementById('apiEnabled').checked = items.apiEnabled;
        document.getElementById('apiKey').value = items.apiKey;
        document.getElementById('whitelist').value = items.whitelist;
    });
}

// Save options to storage
function saveOptions() {
    const securityLevel = document.getElementById('securityLevel').value;
    const notifications = document.getElementById('notifications').checked;
    const apiEnabled = document.getElementById('apiEnabled').checked;
    const apiKey = document.getElementById('apiKey').value;
    const whitelist = document.getElementById('whitelist').value;

    chrome.storage.sync.set({
        securityLevel: securityLevel,
        notifications: notifications,
        apiEnabled: apiEnabled,
        apiKey: apiKey,
        whitelist: whitelist
    }, function() {
        showStatus('Settings saved successfully!', 'success');
        
        // Notify background script of settings change
        chrome.runtime.sendMessage({
            type: 'UPDATE_SETTINGS',
            settings: {
                securityLevel: securityLevel,
                notifications: notifications,
                apiEnabled: apiEnabled,
                apiKey: apiKey,
                whitelist: whitelist
            }
        });
    });
}

// Show status message
function showStatus(message, type) {
    const statusDiv = document.getElementById('status');
    statusDiv.textContent = message;
    statusDiv.className = `status ${type}`;
    statusDiv.style.display = 'block';
    
    // Hide status after 3 seconds
    setTimeout(function() {
        statusDiv.style.display = 'none';
    }, 3000);
}

// Reset to default settings
function resetToDefaults() {
    document.getElementById('securityLevel').value = 'medium';
    document.getElementById('notifications').checked = true;
    document.getElementById('apiEnabled').checked = false;
    document.getElementById('apiKey').value = '';
    document.getElementById('whitelist').value = '';
    
    saveOptions();
}

// Export settings
function exportSettings() {
    chrome.storage.sync.get(null, function(items) {
        const dataStr = JSON.stringify(items, null, 2);
        const dataBlob = new Blob([dataStr], {type: 'application/json'});
        
        const link = document.createElement('a');
        link.href = URL.createObjectURL(dataBlob);
        link.download = 'phishing_detection_settings.json';
        link.click();
    });
}

// Import settings
function importSettings() {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.json';
    
    input.onchange = function(e) {
        const file = e.target.files[0];
        const reader = new FileReader();
        
        reader.onload = function(e) {
            try {
                const settings = JSON.parse(e.target.result);
                chrome.storage.sync.set(settings, function() {
                    showStatus('Settings imported successfully!', 'success');
                    loadOptions(); // Reload the form
                });
            } catch (error) {
                showStatus('Error importing settings: Invalid file format', 'error');
            }
        };
        
        reader.readAsText(file);
    };
    
    input.click();
}

// Clear all data
function clearAllData() {
    if (confirm('Are you sure you want to clear all settings and data? This cannot be undone.')) {
        chrome.storage.sync.clear(function() {
            chrome.storage.local.clear(function() {
                showStatus('All data cleared successfully!', 'success');
                loadOptions(); // Reload with defaults
            });
        });
    }
}

// Get system information
function getSystemInfo() {
    const info = {
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        language: navigator.language,
        cookieEnabled: navigator.cookieEnabled,
        onLine: navigator.onLine,
        timestamp: new Date().toISOString()
    };
    
    console.log('System Info:', info);
    return info;
}

// Test API connection
function testAPIConnection() {
    const apiKey = document.getElementById('apiKey').value;
    
    if (!apiKey) {
        showStatus('Please enter an API key first', 'error');
        return;
    }
    
    // Send test request to background script
    chrome.runtime.sendMessage({
        type: 'TEST_API',
        apiKey: apiKey
    }, function(response) {
        if (response && response.success) {
            showStatus('API connection successful!', 'success');
        } else {
            showStatus('API connection failed: ' + (response ? response.error : 'Unknown error'), 'error');
        }
    });
}

// Add event listeners for additional functionality
document.addEventListener('DOMContentLoaded', function() {
    // Add reset button if needed
    const resetBtn = document.createElement('button');
    resetBtn.textContent = 'Reset to Defaults';
    resetBtn.onclick = resetToDefaults;
    resetBtn.style.cssText = 'background: #6c757d; color: white; padding: 8px 16px; border: none; border-radius: 4px; margin-left: 10px; cursor: pointer;';
    
    const saveBtn = document.querySelector('.save-btn');
    saveBtn.parentNode.insertBefore(resetBtn, saveBtn.nextSibling);
}); 