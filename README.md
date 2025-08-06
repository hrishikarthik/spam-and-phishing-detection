# Phishing Detection System - Browser Extension

A comprehensive browser extension that provides real-time protection against phishing attacks and malicious content using machine learning and threat intelligence APIs.

## 🎯 Project Overview

This project implements a dual-purpose security tool that:
- **Detects spam content** using machine learning-based text classification
- **Scans URLs** for phishing and malicious content in real-time
- **Integrates with IPQS threat intelligence API** for comprehensive security verification
- **Provides user-friendly alerts** and security recommendations

## 🚀 Features

### Core Security Features
- **Real-time URL scanning** - Analyzes URLs before navigation
- **Email content analysis** - Detects spam and phishing attempts in emails
- **Machine learning classification** - Uses trained models for text analysis
- **Threat intelligence integration** - Leverages IPQS API for comprehensive threat data
- **User notification system** - Alerts users about potential threats

### Technical Features
- **Cross-browser compatibility** - Works on Chrome, Firefox, and Edge
- **Performance optimized** - Minimal impact on browsing speed
- **Privacy focused** - Local processing when possible
- **Configurable settings** - User-customizable security levels
- **Detailed logging** - Security event tracking and analysis

## 📁 Project Structure

```
Phishing-Detection-System/
├── extension/                 # Browser extension files
│   ├── manifest.json         # Extension manifest
│   ├── popup/               # Extension popup interface
│   ├── background/          # Background scripts
│   ├── content/            # Content scripts
│   └── assets/             # Icons and resources
├── ml_models/              # Machine learning models
│   ├── spam_classifier/    # Spam detection model
│   ├── phishing_classifier/ # Phishing detection model
│   └── training_data/      # Training datasets
├── api/                    # Backend API (optional)
│   ├── server.py          # Flask/FastAPI server
│   ├── models.py          # Database models
│   └── routes.py          # API endpoints
├── utils/                  # Utility functions
│   ├── url_analyzer.py    # URL analysis utilities
│   ├── text_processor.py  # Text processing utilities
│   └── api_client.py      # IPQS API client
├── tests/                  # Test suite
├── docs/                   # Documentation
└── requirements.txt        # Python dependencies
```

## 🛠️ Installation & Setup

### Prerequisites
- Python 3.8+
- Node.js (for extension development)
- IPQS API key (for threat intelligence)

### Setup Instructions

1. **Clone the repository**:
```bash
git clone <repository-url>
cd Phishing-Detection-System
```

2. **Install Python dependencies**:
```bash
pip install -r requirements.txt
```

3. **Set up API credentials**:
```bash
# Create .env file
echo "IPQS_API_KEY=your_api_key_here" > .env
```


### API Configuration
- **IPQS API Key**: Threat intelligence access
- **Rate Limiting**: API call management
- **Cache Settings**: Response caching

