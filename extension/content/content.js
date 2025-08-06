/**
 * Content Script for Phishing Detection System
 * Runs on web pages to detect phishing content and show warnings
 */

class ContentAnalyzer {
    constructor() {
        this.currentURL = window.location.href;
        this.warningOverlay = null;
        this.analysisResults = null;
        this.init();
    }

    init() {
        this.setupMessageListener();
        this.analyzePageContent();
        this.monitorFormSubmissions();
        this.detectSuspiciousElements();
    }

    setupMessageListener() {
        chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
            switch (message.type) {
                case 'SHOW_WARNING':
                    this.showWarningOverlay(message.threatAnalysis);
                    break;
                case 'HIDE_WARNING':
                    this.hideWarningOverlay();
                    break;
                case 'ANALYZE_CONTENT':
                    const analysis = this.analyzePageContent();
                    sendResponse(analysis);
                    break;
            }
        });
    }

    analyzePageContent() {
        const analysis = {
            url: this.currentURL,
            title: document.title,
            forms: this.analyzeForms(),
            links: this.analyzeLinks(),
            text: this.analyzeText(),
            images: this.analyzeImages(),
            riskScore: 0,
            threats: []
        };

        // Calculate overall risk score
        analysis.riskScore = this.calculateRiskScore(analysis);
        analysis.threats = this.identifyThreats(analysis);

        this.analysisResults = analysis;
        return analysis;
    }

    analyzeForms() {
        const forms = document.querySelectorAll('form');
        const formAnalysis = [];

        forms.forEach((form, index) => {
            const inputs = form.querySelectorAll('input, textarea, select');
            const sensitiveFields = [];
            const suspiciousAttributes = [];

            inputs.forEach(input => {
                const fieldName = input.name || input.id || '';
                const fieldType = input.type || 'text';
                const fieldValue = input.value || '';

                // Check for sensitive field names
                if (this.isSensitiveField(fieldName)) {
                    sensitiveFields.push({
                        name: fieldName,
                        type: fieldType,
                        value: fieldValue
                    });
                }

                // Check for suspicious attributes
                if (this.hasSuspiciousAttributes(input)) {
                    suspiciousAttributes.push({
                        element: input.tagName,
                        attributes: this.getSuspiciousAttributes(input)
                    });
                }
            });

            formAnalysis.push({
                index,
                action: form.action,
                method: form.method,
                sensitiveFields,
                suspiciousAttributes,
                riskScore: this.calculateFormRisk(sensitiveFields, suspiciousAttributes)
            });
        });

        return formAnalysis;
    }

    analyzeLinks() {
        const links = document.querySelectorAll('a[href]');
        const linkAnalysis = [];

        links.forEach(link => {
            const href = link.href;
            const text = link.textContent.trim();
            const title = link.title;

            const analysis = {
                href,
                text,
                title,
                isExternal: this.isExternalLink(href),
                isSuspicious: this.isSuspiciousLink(href, text),
                riskScore: 0
            };

            analysis.riskScore = this.calculateLinkRisk(analysis);
            linkAnalysis.push(analysis);
        });

        return linkAnalysis;
    }

    analyzeText() {
        const textContent = document.body.textContent || '';
        const textAnalysis = {
            length: textContent.length,
            suspiciousKeywords: this.findSuspiciousKeywords(textContent),
            urgencyIndicators: this.findUrgencyIndicators(textContent),
            grammarErrors: this.detectGrammarErrors(textContent),
            riskScore: 0
        };

        textAnalysis.riskScore = this.calculateTextRisk(textAnalysis);
        return textAnalysis;
    }

    analyzeImages() {
        const images = document.querySelectorAll('img');
        const imageAnalysis = [];

        images.forEach(img => {
            const analysis = {
                src: img.src,
                alt: img.alt,
                title: img.title,
                isLogo: this.isLogoImage(img),
                isSuspicious: this.isSuspiciousImage(img),
                riskScore: 0
            };

            analysis.riskScore = this.calculateImageRisk(analysis);
            imageAnalysis.push(analysis);
        });

        return imageAnalysis;
    }

    isSensitiveField(fieldName) {
        const sensitivePatterns = [
            /password/i,
            /credit.?card/i,
            /ssn|social.?security/i,
            /account.?number/i,
            /routing.?number/i,
            /cvv|cvc|cvv2/i,
            /pin/i,
            /dob|birth.?date/i,
            /driver.?license/i,
            /passport/i
        ];

        return sensitivePatterns.some(pattern => pattern.test(fieldName));
    }

    hasSuspiciousAttributes(element) {
        const suspiciousAttrs = ['autocomplete', 'data-testid', 'data-qa'];
        return suspiciousAttrs.some(attr => element.hasAttribute(attr));
    }

    getSuspiciousAttributes(element) {
        const suspiciousAttrs = ['autocomplete', 'data-testid', 'data-qa'];
        const found = {};
        
        suspiciousAttrs.forEach(attr => {
            if (element.hasAttribute(attr)) {
                found[attr] = element.getAttribute(attr);
            }
        });

        return found;
    }

    isExternalLink(href) {
        try {
            const url = new URL(href);
            return url.hostname !== window.location.hostname;
        } catch {
            return false;
        }
    }

    isSuspiciousLink(href, text) {
        const suspiciousPatterns = [
            /bit\.ly|tinyurl|goo\.gl/i,
            /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/,
            /(login|signin|verify|secure|account|banking)/i
        ];

        return suspiciousPatterns.some(pattern => 
            pattern.test(href) || pattern.test(text)
        );
    }

    findSuspiciousKeywords(text) {
        const suspiciousKeywords = [
            'urgent', 'immediate', 'account suspended', 'verify now',
            'security alert', 'unauthorized access', 'confirm details',
            'update information', 'account locked', 'suspicious activity',
            'click here', 'limited time', 'act now', 'don\'t delay'
        ];

        return suspiciousKeywords.filter(keyword => 
            text.toLowerCase().includes(keyword.toLowerCase())
        );
    }

    findUrgencyIndicators(text) {
        const urgencyPatterns = [
            /within \d+ (hours?|minutes?|days?)/i,
            /expires? (soon|today|tomorrow)/i,
            /limited time offer/i,
            /act now/i,
            /don't delay/i,
            /immediate action required/i
        ];

        return urgencyPatterns.filter(pattern => pattern.test(text));
    }

    detectGrammarErrors(text) {
        // Simple grammar error detection
        const commonErrors = [
            /your account is been/i,
            /please to verify/i,
            /we needs to/i,
            /click here to verify your account/i
        ];

        return commonErrors.filter(pattern => pattern.test(text));
    }

    isLogoImage(img) {
        const logoPatterns = [
            /logo/i,
            /brand/i,
            /icon/i
        ];

        return logoPatterns.some(pattern => 
            pattern.test(img.alt || '') || 
            pattern.test(img.title || '') ||
            pattern.test(img.src || '')
        );
    }

    isSuspiciousImage(img) {
        // Check for suspicious image characteristics
        const suspiciousPatterns = [
            /temp/i,
            /placeholder/i,
            /fake/i,
            /test/i
        ];

        return suspiciousPatterns.some(pattern => 
            pattern.test(img.src || '') ||
            pattern.test(img.alt || '')
        );
    }

    calculateFormRisk(sensitiveFields, suspiciousAttributes) {
        let riskScore = 0;
        
        riskScore += sensitiveFields.length * 15;
        riskScore += suspiciousAttributes.length * 10;
        
        return Math.min(riskScore, 100);
    }

    calculateLinkRisk(linkAnalysis) {
        let riskScore = 0;
        
        if (linkAnalysis.isExternal) riskScore += 10;
        if (linkAnalysis.isSuspicious) riskScore += 25;
        
        return Math.min(riskScore, 100);
    }

    calculateTextRisk(textAnalysis) {
        let riskScore = 0;
        
        riskScore += textAnalysis.suspiciousKeywords.length * 5;
        riskScore += textAnalysis.urgencyIndicators.length * 10;
        riskScore += textAnalysis.grammarErrors.length * 15;
        
        return Math.min(riskScore, 100);
    }

    calculateImageRisk(imageAnalysis) {
        let riskScore = 0;
        
        if (imageAnalysis.isSuspicious) riskScore += 20;
        if (!imageAnalysis.isLogo) riskScore += 5;
        
        return Math.min(riskScore, 100);
    }

    calculateRiskScore(analysis) {
        const weights = {
            forms: 0.4,
            links: 0.2,
            text: 0.3,
            images: 0.1
        };

        const formRisk = analysis.forms.reduce((sum, form) => sum + form.riskScore, 0) / Math.max(analysis.forms.length, 1);
        const linkRisk = analysis.links.reduce((sum, link) => sum + link.riskScore, 0) / Math.max(analysis.links.length, 1);
        const textRisk = analysis.text.riskScore;
        const imageRisk = analysis.images.reduce((sum, img) => sum + img.riskScore, 0) / Math.max(analysis.images.length, 1);

        return Math.round(
            (formRisk * weights.forms) +
            (linkRisk * weights.links) +
            (textRisk * weights.text) +
            (imageRisk * weights.images)
        );
    }

    identifyThreats(analysis) {
        const threats = [];

        if (analysis.forms.some(form => form.riskScore > 50)) {
            threats.push('suspicious_forms');
        }

        if (analysis.links.some(link => link.riskScore > 30)) {
            threats.push('suspicious_links');
        }

        if (analysis.text.riskScore > 40) {
            threats.push('suspicious_content');
        }

        if (analysis.images.some(img => img.riskScore > 20)) {
            threats.push('suspicious_images');
        }

        return threats;
    }

    monitorFormSubmissions() {
        document.addEventListener('submit', (event) => {
            const form = event.target;
            const formAnalysis = this.analyzeForms().find(f => 
                f.action === form.action || f.index === Array.from(document.forms).indexOf(form)
            );

            if (formAnalysis && formAnalysis.riskScore > 50) {
                this.showFormWarning(form, formAnalysis);
            }
        });
    }

    detectSuspiciousElements() {
        // Monitor for dynamically added suspicious elements
        const observer = new MutationObserver((mutations) => {
            mutations.forEach((mutation) => {
                mutation.addedNodes.forEach((node) => {
                    if (node.nodeType === Node.ELEMENT_NODE) {
                        this.checkSuspiciousElement(node);
                    }
                });
            });
        });

        observer.observe(document.body, {
            childList: true,
            subtree: true
        });
    }

    checkSuspiciousElement(element) {
        // Check for suspicious iframes
        if (element.tagName === 'IFRAME') {
            const src = element.src;
            if (this.isSuspiciousIframe(src)) {
                this.showIframeWarning(element);
            }
        }

        // Check for suspicious scripts
        if (element.tagName === 'SCRIPT') {
            const src = element.src;
            const content = element.textContent;
            if (this.isSuspiciousScript(src, content)) {
                this.showScriptWarning(element);
            }
        }
    }

    isSuspiciousIframe(src) {
        const suspiciousPatterns = [
            /bit\.ly|tinyurl|goo\.gl/i,
            /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/,
            /(login|signin|verify)/i
        ];

        return suspiciousPatterns.some(pattern => pattern.test(src));
    }

    isSuspiciousScript(src, content) {
        const suspiciousPatterns = [
            /eval\s*\(/i,
            /document\.write/i,
            /innerHTML\s*=/i,
            /location\.href/i
        ];

        return suspiciousPatterns.some(pattern => 
            pattern.test(content) || pattern.test(src)
        );
    }

    showWarningOverlay(threatAnalysis) {
        if (this.warningOverlay) {
            this.hideWarningOverlay();
        }

        this.warningOverlay = document.createElement('div');
        this.warningOverlay.id = 'phishing-detection-warning';
        this.warningOverlay.innerHTML = this.createWarningHTML(threatAnalysis);
        this.warningOverlay.style.cssText = this.getWarningStyles();

        document.body.appendChild(this.warningOverlay);

        // Add event listeners
        this.warningOverlay.querySelector('.close-warning').addEventListener('click', () => {
            this.hideWarningOverlay();
        });

        this.warningOverlay.querySelector('.proceed-anyway').addEventListener('click', () => {
            this.hideWarningOverlay();
        });
    }

    hideWarningOverlay() {
        if (this.warningOverlay) {
            this.warningOverlay.remove();
            this.warningOverlay = null;
        }
    }

    createWarningHTML(threatAnalysis) {
        return `
            <div class="warning-content">
                <div class="warning-header">
                    <h2>⚠️ Security Warning</h2>
                    <button class="close-warning">×</button>
                </div>
                <div class="warning-body">
                    <p><strong>Risk Level:</strong> ${threatAnalysis.category.toUpperCase()}</p>
                    <p><strong>Risk Score:</strong> ${threatAnalysis.riskScore}%</p>
                    <p><strong>Confidence:</strong> ${Math.round(threatAnalysis.confidence * 100)}%</p>
                    ${threatAnalysis.threats.length > 0 ? 
                        `<p><strong>Threats Detected:</strong> ${threatAnalysis.threats.join(', ')}</p>` : 
                        ''
                    }
                    <p>This page may contain phishing content or malicious elements. Proceed with caution.</p>
                </div>
                <div class="warning-actions">
                    <button class="proceed-anyway">Proceed Anyway</button>
                    <button class="go-back" onclick="history.back()">Go Back</button>
                </div>
            </div>
        `;
    }

    getWarningStyles() {
        return `
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0, 0, 0, 0.8);
            z-index: 999999;
            display: flex;
            align-items: center;
            justify-content: center;
            font-family: Arial, sans-serif;
        `;
    }

    showFormWarning(form, formAnalysis) {
        const warning = document.createElement('div');
        warning.innerHTML = `
            <div style="
                position: fixed;
                top: 20px;
                right: 20px;
                background: #ff4444;
                color: white;
                padding: 15px;
                border-radius: 5px;
                z-index: 999999;
                max-width: 300px;
                box-shadow: 0 4px 8px rgba(0,0,0,0.3);
            ">
                <h4>⚠️ Suspicious Form Detected</h4>
                <p>This form contains sensitive fields and may be a phishing attempt.</p>
                <button onclick="this.parentElement.remove()" style="
                    background: white;
                    color: #ff4444;
                    border: none;
                    padding: 5px 10px;
                    border-radius: 3px;
                    cursor: pointer;
                ">Dismiss</button>
            </div>
        `;
        document.body.appendChild(warning);
    }

    showIframeWarning(iframe) {
        iframe.style.border = '3px solid #ff4444';
        iframe.style.boxShadow = '0 0 10px #ff4444';
    }

    showScriptWarning(script) {
        console.warn('Suspicious script detected:', script.src || 'inline script');
    }
}

// Initialize the content analyzer
const contentAnalyzer = new ContentAnalyzer(); 