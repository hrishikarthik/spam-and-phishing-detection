/**
 * Popup JavaScript for Phishing Detection System
 * Handles user interface interactions and communication with background service
 */

class PopupController {
    constructor() {
        this.currentTab = null;
        this.currentAnalysis = null;
        this.settings = {};
        this.init();
    }

    async init() {
        await this.loadCurrentTab();
        await this.loadSettings();
        this.setupEventListeners();
        this.updateUI();
        this.loadStatistics();
    }

    async loadCurrentTab() {
        try {
            const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
            this.currentTab = tabs[0];
        } catch (error) {
            console.error('Error loading current tab:', error);
        }
    }

    async loadSettings() {
        try {
            const result = await chrome.storage.sync.get(['settings']);
            this.settings = result.settings || {
                securityLevel: 'medium',
                notifications: true,
                useAPI: false
            };
        } catch (error) {
            console.error('Error loading settings:', error);
        }
    }

    setupEventListeners() {
        // Quick action buttons
        document.getElementById('scanCurrentPage').addEventListener('click', () => {
            this.scanCurrentPage();
        });

        document.getElementById('viewHistory').addEventListener('click', () => {
            this.openHistoryPage();
        });

        document.getElementById('openSettings').addEventListener('click', () => {
            this.openSettingsPage();
        });

        // Settings controls
        document.getElementById('securityLevel').addEventListener('change', (e) => {
            this.updateSetting('securityLevel', e.target.value);
        });

        document.getElementById('notifications').addEventListener('change', (e) => {
            this.updateSetting('notifications', e.target.checked);
        });

        document.getElementById('apiEnabled').addEventListener('change', (e) => {
            this.updateSetting('useAPI', e.target.checked);
        });

        // Footer buttons
        document.getElementById('reportIssue').addEventListener('click', () => {
            this.reportIssue();
        });

        document.getElementById('help').addEventListener('click', () => {
            this.openHelp();
        });

        // Modal controls
        document.getElementById('closeModal').addEventListener('click', () => {
            this.hideModal();
        });

        document.getElementById('modalCancel').addEventListener('click', () => {
            this.hideModal();
        });

        document.getElementById('modalProceed').addEventListener('click', () => {
            this.proceedAnyway();
        });

        // Update settings UI when popup opens
        this.updateSettingsUI();
    }

    updateSettingsUI() {
        document.getElementById('securityLevel').value = this.settings.securityLevel || 'medium';
        document.getElementById('notifications').checked = this.settings.notifications !== false;
        document.getElementById('apiEnabled').checked = this.settings.useAPI || false;
    }

    async updateSetting(key, value) {
        this.settings[key] = value;
        
        try {
            await chrome.storage.sync.set({ settings: this.settings });
            
            // Notify background service
            await chrome.runtime.sendMessage({
                type: 'UPDATE_SETTINGS',
                settings: { [key]: value }
            });
        } catch (error) {
            console.error('Error updating setting:', error);
        }
    }

    async updateUI() {
        if (!this.currentTab) return;

        // Update current URL
        const urlDisplay = document.getElementById('currentURL');
        urlDisplay.textContent = this.currentTab.url || 'No URL available';

        // Analyze current page
        await this.analyzeCurrentPage();
    }

    async analyzeCurrentPage() {
        if (!this.currentTab || !this.currentTab.url) return;

        try {
            this.showLoading(true);

            // Get analysis from background service
            const analysis = await chrome.runtime.sendMessage({
                type: 'ANALYZE_URL',
                url: this.currentTab.url
            });

            this.currentAnalysis = analysis;
            this.updateAnalysisUI(analysis);

        } catch (error) {
            console.error('Error analyzing current page:', error);
            this.showError('Failed to analyze current page');
        } finally {
            this.showLoading(false);
        }
    }

    updateAnalysisUI(analysis) {
        // Update risk score
        const riskScoreElement = document.getElementById('riskScore');
        const riskCategoryElement = document.getElementById('riskCategory');
        
        riskScoreElement.textContent = `${analysis.riskScore}%`;
        riskCategoryElement.textContent = analysis.category.toUpperCase();

        // Update risk score styling
        riskScoreElement.className = 'score-value';
        riskCategoryElement.className = 'risk-category';

        if (analysis.riskScore >= 80) {
            riskScoreElement.classList.add('high-risk');
            riskCategoryElement.classList.add('high');
        } else if (analysis.riskScore >= 50) {
            riskScoreElement.classList.add('medium-risk');
            riskCategoryElement.classList.add('medium');
        } else if (analysis.riskScore >= 20) {
            riskScoreElement.classList.add('low-risk');
            riskCategoryElement.classList.add('low');
        } else {
            riskCategoryElement.classList.add('safe');
        }

        // Update threats list
        this.updateThreatsList(analysis.threats);
    }

    updateThreatsList(threats) {
        const threatsList = document.getElementById('threatsItems');
        threatsList.innerHTML = '';

        if (threats && threats.length > 0) {
            threats.forEach(threat => {
                const li = document.createElement('li');
                li.textContent = this.formatThreatName(threat);
                threatsList.appendChild(li);
            });
        } else {
            const li = document.createElement('li');
            li.textContent = 'No threats detected';
            li.style.color = '#28a745';
            li.style.borderLeftColor = '#28a745';
            threatsList.appendChild(li);
        }
    }

    formatThreatName(threat) {
        return threat
            .split('_')
            .map(word => word.charAt(0).toUpperCase() + word.slice(1))
            .join(' ');
    }

    async scanCurrentPage() {
        await this.analyzeCurrentPage();
        
        // Also trigger content script analysis
        try {
            await chrome.tabs.sendMessage(this.currentTab.id, {
                type: 'ANALYZE_CONTENT'
            });
        } catch (error) {
            console.error('Error triggering content analysis:', error);
        }
    }

    async loadStatistics() {
        try {
            const stats = await chrome.runtime.sendMessage({
                type: 'GET_STATS'
            });

            this.updateStatisticsUI(stats);
        } catch (error) {
            console.error('Error loading statistics:', error);
        }
    }

    updateStatisticsUI(stats) {
        document.getElementById('totalScans').textContent = stats.totalScans || 0;
        document.getElementById('highRiskScans').textContent = stats.highRiskScans || 0;
        document.getElementById('mediumRiskScans').textContent = stats.mediumRiskScans || 0;
        document.getElementById('lowRiskScans').textContent = stats.lowRiskScans || 0;
    }

    showLoading(show) {
        const loadingOverlay = document.getElementById('loadingOverlay');
        if (show) {
            loadingOverlay.classList.add('show');
        } else {
            loadingOverlay.classList.remove('show');
        }
    }

    showError(message) {
        // Create a temporary error message
        const errorDiv = document.createElement('div');
        errorDiv.textContent = message;
        errorDiv.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            background: #dc3545;
            color: white;
            padding: 12px 16px;
            border-radius: 4px;
            z-index: 1002;
            font-size: 14px;
            box-shadow: 0 4px 8px rgba(0,0,0,0.2);
        `;

        document.body.appendChild(errorDiv);

        setTimeout(() => {
            errorDiv.remove();
        }, 3000);
    }

    showModal(content) {
        const modalBody = document.getElementById('modalBody');
        modalBody.innerHTML = content;
        document.getElementById('warningModal').classList.add('show');
    }

    hideModal() {
        document.getElementById('warningModal').classList.remove('show');
    }

    async openHistoryPage() {
        try {
            await chrome.tabs.create({
                url: chrome.runtime.getURL('history/history.html')
            });
        } catch (error) {
            console.error('Error opening history page:', error);
        }
    }

    async openSettingsPage() {
        try {
            await chrome.tabs.create({
                url: chrome.runtime.getURL('options/options.html')
            });
        } catch (error) {
            console.error('Error opening settings page:', error);
        }
    }

    async reportIssue() {
        try {
            await chrome.tabs.create({
                url: 'https://github.com/your-repo/phishing-detection/issues'
            });
        } catch (error) {
            console.error('Error opening issue report:', error);
        }
    }

    async openHelp() {
        try {
            await chrome.tabs.create({
                url: chrome.runtime.getURL('docs/help.html')
            });
        } catch (error) {
            console.error('Error opening help:', error);
        }
    }

    async proceedAnyway() {
        this.hideModal();
        
        // Log the user's decision
        try {
            await chrome.runtime.sendMessage({
                type: 'LOG_USER_DECISION',
                decision: 'proceed',
                url: this.currentTab.url,
                analysis: this.currentAnalysis
            });
        } catch (error) {
            console.error('Error logging user decision:', error);
        }
    }

    // Utility methods
    formatDate(date) {
        return new Intl.DateTimeFormat('en-US', {
            year: 'numeric',
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit'
        }).format(date);
    }

    truncateText(text, maxLength = 50) {
        if (text.length <= maxLength) return text;
        return text.substring(0, maxLength) + '...';
    }

    getRiskColor(riskScore) {
        if (riskScore >= 80) return '#dc3545';
        if (riskScore >= 50) return '#ffc107';
        if (riskScore >= 20) return '#17a2b8';
        return '#28a745';
    }

    getRiskLabel(riskScore) {
        if (riskScore >= 80) return 'High Risk';
        if (riskScore >= 50) return 'Medium Risk';
        if (riskScore >= 20) return 'Low Risk';
        return 'Safe';
    }
}

// Initialize popup when DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    const popup = new PopupController();
});

// Handle window focus to refresh data
window.addEventListener('focus', () => {
    // Refresh current tab and analysis when popup is focused
    if (window.popupController) {
        window.popupController.loadCurrentTab();
        window.popupController.updateUI();
    }
});

// Export for debugging
window.PopupController = PopupController; 