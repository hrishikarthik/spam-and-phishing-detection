/**
 * Background Service Worker for Phishing Detection System
 * Handles URL scanning, threat detection, and API communication
 */

class PhishingDetectionService {
    constructor() {
        this.settings = {
            securityLevel: 'medium',
            scanFrequency: 'realtime',
            notifications: true,
            whitelist: []
        };
        this.cache = new Map();
        this.init();
    }

    async init() {
        await this.loadSettings();
        this.setupEventListeners();
        this.startPeriodicScan();
    }

    async loadSettings() {
        try {
            const result = await chrome.storage.sync.get(['settings']);
            this.settings = { ...this.settings, ...result.settings };
        } catch (error) {
            console.error('Error loading settings:', error);
        }
    }

    setupEventListeners() {
        // Monitor web navigation
        chrome.webNavigation.onBeforeNavigate.addListener(
            this.handleNavigation.bind(this)
        );

        // Monitor web requests
        chrome.webRequest.onBeforeRequest.addListener(
            this.handleRequest.bind(this),
            { urls: ["<all_urls>"] },
            ["requestBody"]
        );

        // Handle messages from popup and content scripts
        chrome.runtime.onMessage.addListener(
            this.handleMessage.bind(this)
        );

        // Handle tab updates
        chrome.tabs.onUpdated.addListener(
            this.handleTabUpdate.bind(this)
        );
    }

    async handleNavigation(details) {
        if (details.frameId === 0) { // Main frame only
            const url = details.url;
            const threatAnalysis = await this.analyzeURL(url);
            
            if (threatAnalysis.riskScore > this.getRiskThreshold()) {
                await this.showWarning(details.tabId, threatAnalysis);
            }
        }
    }

    async handleRequest(details) {
        const url = details.url;
        
        // Check if URL is in cache
        if (this.cache.has(url)) {
            const cachedResult = this.cache.get(url);
            if (Date.now() - cachedResult.timestamp < 300000) { // 5 minutes cache
                return;
            }
        }

        // Analyze URL
        const threatAnalysis = await this.analyzeURL(url);
        this.cache.set(url, {
            ...threatAnalysis,
            timestamp: Date.now()
        });

        if (threatAnalysis.riskScore > this.getRiskThreshold()) {
            await this.blockRequest(details, threatAnalysis);
        }
    }

    async handleMessage(message, sender, sendResponse) {
        switch (message.type) {
            case 'ANALYZE_URL':
                const analysis = await this.analyzeURL(message.url);
                sendResponse(analysis);
                break;
            
            case 'GET_SETTINGS':
                sendResponse(this.settings);
                break;
            
            case 'UPDATE_SETTINGS':
                this.settings = { ...this.settings, ...message.settings };
                await chrome.storage.sync.set({ settings: this.settings });
                sendResponse({ success: true });
                break;
            
            case 'GET_STATS':
                const stats = await this.getStatistics();
                sendResponse(stats);
                break;
            
            default:
                sendResponse({ error: 'Unknown message type' });
        }
        return true; // Keep message channel open for async response
    }

    async handleTabUpdate(tabId, changeInfo, tab) {
        if (changeInfo.status === 'loading' && tab.url) {
            const threatAnalysis = await this.analyzeURL(tab.url);
            if (threatAnalysis.riskScore > this.getRiskThreshold()) {
                await this.showWarning(tabId, threatAnalysis);
            }
        }
    }

    async analyzeURL(url) {
        try {
            // Local analysis
            const localAnalysis = this.performLocalAnalysis(url);
            
            // API analysis (if enabled)
            let apiAnalysis = null;
            if (this.settings.useAPI) {
                apiAnalysis = await this.performAPIAnalysis(url);
            }

            // Combine results
            const combinedAnalysis = this.combineAnalysisResults(localAnalysis, apiAnalysis);
            
            // Log analysis
            await this.logAnalysis(url, combinedAnalysis);
            
            return combinedAnalysis;
        } catch (error) {
            console.error('Error analyzing URL:', error);
            return {
                riskScore: 0,
                category: 'unknown',
                confidence: 0,
                threats: [],
                error: error.message
            };
        }
    }

    performLocalAnalysis(url) {
        const urlObj = new URL(url);
        let riskScore = 0;
        const threats = [];

        // Check for suspicious patterns
        if (this.hasSuspiciousPatterns(url)) {
            riskScore += 30;
            threats.push('suspicious_patterns');
        }

        // Check domain age (if available)
        if (this.isNewDomain(urlObj.hostname)) {
            riskScore += 20;
            threats.push('new_domain');
        }

        // Check for SSL certificate issues
        if (!this.hasValidSSL(url)) {
            riskScore += 25;
            threats.push('ssl_issues');
        }

        // Check for IP-based URLs
        if (this.isIPBasedURL(urlObj.hostname)) {
            riskScore += 15;
            threats.push('ip_based_url');
        }

        // Check for suspicious TLDs
        if (this.hasSuspiciousTLD(urlObj.hostname)) {
            riskScore += 10;
            threats.push('suspicious_tld');
        }

        return {
            riskScore: Math.min(riskScore, 100),
            category: this.categorizeRisk(riskScore),
            confidence: 0.7,
            threats,
            source: 'local'
        };
    }

    async performAPIAnalysis(url) {
        try {
            const apiKey = await this.getAPIKey();
            if (!apiKey) {
                return null;
            }

            const response = await fetch(`https://www.ipqualityscore.com/api/json/url/${apiKey}/${encodeURIComponent(url)}`);
            const data = await response.json();

            return {
                riskScore: data.risk_score || 0,
                category: data.category || 'unknown',
                confidence: 0.9,
                threats: this.parseAPIThreats(data),
                source: 'api',
                rawData: data
            };
        } catch (error) {
            console.error('API analysis failed:', error);
            return null;
        }
    }

    combineAnalysisResults(local, api) {
        if (!api) {
            return local;
        }

        // Weighted combination
        const localWeight = 0.3;
        const apiWeight = 0.7;

        const combinedRiskScore = (local.riskScore * localWeight) + (api.riskScore * apiWeight);
        const combinedConfidence = (local.confidence * localWeight) + (api.confidence * apiWeight);

        return {
            riskScore: Math.round(combinedRiskScore),
            category: api.category || local.category,
            confidence: Math.round(combinedConfidence * 100) / 100,
            threats: [...new Set([...local.threats, ...api.threats])],
            source: 'combined',
            localAnalysis: local,
            apiAnalysis: api
        };
    }

    hasSuspiciousPatterns(url) {
        const suspiciousPatterns = [
            /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/, // IP addresses
            /[a-zA-Z0-9]{20,}/, // Very long random strings
            /[^a-zA-Z0-9.-]/g, // Special characters
            /(login|signin|verify|secure|account|banking)/i // Suspicious keywords
        ];

        return suspiciousPatterns.some(pattern => pattern.test(url));
    }

    isNewDomain(hostname) {
        // This would typically check against a domain age database
        // For now, we'll use a simple heuristic
        return hostname.length > 20 || hostname.includes('temp') || hostname.includes('test');
    }

    hasValidSSL(url) {
        return url.startsWith('https://');
    }

    isIPBasedURL(hostname) {
        const ipPattern = /^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/;
        return ipPattern.test(hostname);
    }

    hasSuspiciousTLD(hostname) {
        const suspiciousTLDs = ['.tk', '.ml', '.ga', '.cf', '.gq'];
        return suspiciousTLDs.some(tld => hostname.endsWith(tld));
    }

    categorizeRisk(riskScore) {
        if (riskScore >= 80) return 'high';
        if (riskScore >= 50) return 'medium';
        if (riskScore >= 20) return 'low';
        return 'safe';
    }

    parseAPIThreats(data) {
        const threats = [];
        if (data.suspicious) threats.push('suspicious');
        if (data.phishing) threats.push('phishing');
        if (data.malware) threats.push('malware');
        if (data.spam) threats.push('spam');
        return threats;
    }

    getRiskThreshold() {
        const thresholds = {
            low: 70,
            medium: 50,
            high: 30
        };
        return thresholds[this.settings.securityLevel] || 50;
    }

    async showWarning(tabId, threatAnalysis) {
        if (!this.settings.notifications) return;

        const notificationOptions = {
            type: 'basic',
            iconUrl: 'assets/icon48.png',
            title: 'Security Warning',
            message: `Potential threat detected: ${threatAnalysis.category} risk (${threatAnalysis.riskScore}%)`
        };

        await chrome.notifications.create(`threat_${tabId}`, notificationOptions);

        // Send message to content script to show warning overlay
        try {
            await chrome.tabs.sendMessage(tabId, {
                type: 'SHOW_WARNING',
                threatAnalysis
            });
        } catch (error) {
            console.error('Could not send warning to tab:', error);
        }
    }

    async blockRequest(details, threatAnalysis) {
        // This would typically redirect to a warning page
        console.log('Blocking request:', details.url, threatAnalysis);
    }

    async getAPIKey() {
        try {
            const result = await chrome.storage.sync.get(['apiKey']);
            return result.apiKey;
        } catch (error) {
            console.error('Error getting API key:', error);
            return null;
        }
    }

    async logAnalysis(url, analysis) {
        const logEntry = {
            url,
            timestamp: Date.now(),
            analysis
        };

        try {
            const result = await chrome.storage.local.get(['analysisLog']);
            const log = result.analysisLog || [];
            log.push(logEntry);
            
            // Keep only last 1000 entries
            if (log.length > 1000) {
                log.splice(0, log.length - 1000);
            }
            
            await chrome.storage.local.set({ analysisLog: log });
        } catch (error) {
            console.error('Error logging analysis:', error);
        }
    }

    async getStatistics() {
        try {
            const result = await chrome.storage.local.get(['analysisLog']);
            const log = result.analysisLog || [];
            
            const stats = {
                totalScans: log.length,
                highRiskScans: log.filter(entry => entry.analysis.riskScore >= 80).length,
                mediumRiskScans: log.filter(entry => entry.analysis.riskScore >= 50 && entry.analysis.riskScore < 80).length,
                lowRiskScans: log.filter(entry => entry.analysis.riskScore >= 20 && entry.analysis.riskScore < 50).length,
                safeScans: log.filter(entry => entry.analysis.riskScore < 20).length
            };

            return stats;
        } catch (error) {
            console.error('Error getting statistics:', error);
            return {};
        }
    }

    startPeriodicScan() {
        // Perform periodic scans every 5 minutes
        setInterval(async () => {
            const tabs = await chrome.tabs.query({ active: true });
            for (const tab of tabs) {
                if (tab.url) {
                    await this.analyzeURL(tab.url);
                }
            }
        }, 300000); // 5 minutes
    }
}

// Initialize the service
const phishingDetectionService = new PhishingDetectionService(); 