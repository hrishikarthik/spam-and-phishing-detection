#!/usr/bin/env python3
"""
Setup Script for Phishing Detection System
Installs dependencies and configures the system
"""

import os
import sys
import subprocess
import json
from pathlib import Path

def run_command(command, description):
    """Run a command and handle errors"""
    print(f"🔄 {description}...")
    try:
        result = subprocess.run(command, shell=True, check=True, capture_output=True, text=True)
        print(f"✅ {description} completed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ {description} failed: {e}")
        print(f"Error output: {e.stderr}")
        return False

def check_python_version():
    """Check if Python version is compatible"""
    print("🐍 Checking Python version...")
    
    if sys.version_info < (3, 8):
        print("❌ Python 3.8 or higher is required")
        print(f"Current version: {sys.version}")
        return False
    
    print(f"✅ Python {sys.version.split()[0]} is compatible")
    return True

def install_dependencies():
    """Install Python dependencies"""
    print("📦 Installing Python dependencies...")
    
    if not run_command("pip install -r requirements.txt", "Installing requirements"):
        return False
    
    # Install additional geospatial dependencies if needed
    print("🔧 Installing additional dependencies...")
    
    additional_packages = [
        "nltk",
        "scikit-learn",
        "pandas",
        "numpy"
    ]
    
    for package in additional_packages:
        if not run_command(f"pip install {package}", f"Installing {package}"):
            print(f"⚠️  Warning: Failed to install {package}")
    
    return True

def download_nltk_data():
    """Download required NLTK data"""
    print("📚 Downloading NLTK data...")
    
    nltk_commands = [
        "python -c \"import nltk; nltk.download('punkt')\"",
        "python -c \"import nltk; nltk.download('stopwords')\"",
        "python -c \"import nltk; nltk.download('wordnet')\""
    ]
    
    for command in nltk_commands:
        if not run_command(command, "Downloading NLTK data"):
            print("⚠️  Warning: Some NLTK data download failed")
    
    return True

def create_directories():
    """Create necessary directories"""
    print("📁 Creating directories...")
    
    directories = [
        "ml_models/spam_classifier",
        "ml_models/phishing_classifier",
        "ml_models/training_data",
        "data",
        "logs",
        "config"
    ]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        print(f"✅ Created directory: {directory}")
    
    return True

def create_config_files():
    """Create configuration files"""
    print("⚙️  Creating configuration files...")
    
    # Default configuration
    config = {
        "api": {
            "ipqs_api_key": "",
            "enable_api": False,
            "rate_limit": 1.0
        },
        "security": {
            "default_level": "medium",
            "enable_notifications": True,
            "cache_duration": 3600
        },
        "logging": {
            "level": "INFO",
            "file": "logs/phishing_detection.log",
            "max_size": "10MB"
        }
    }
    
    # Save config
    with open("config/config.json", "w") as f:
        json.dump(config, f, indent=2)
    
    print("✅ Created config/config.json")
    
    # Create .env template
    env_template = """# Phishing Detection System Configuration
# Copy this file to .env and fill in your values

# IPQS API Configuration
IPQS_API_KEY=your_api_key_here

# Security Settings
SECURITY_LEVEL=medium
ENABLE_NOTIFICATIONS=true
CACHE_DURATION=3600

# Logging
LOG_LEVEL=INFO
"""
    
    with open(".env.template", "w") as f:
        f.write(env_template)
    
    print("✅ Created .env.template")
    
    return True

def train_models():
    """Train the machine learning models"""
    print("🤖 Training machine learning models...")
    
    # Train spam detector
    spam_script = """
import sys
sys.path.append('.')
from ml_models.spam_classifier.spam_detector import SpamDetector

detector = SpamDetector()
detector.train_model()
detector.save_model('ml_models/spam_classifier/spam_detector_model.pkl')
print("Spam detector trained and saved")
"""
    
    with open("train_spam_model.py", "w") as f:
        f.write(spam_script)
    
    if not run_command("python train_spam_model.py", "Training spam detection model"):
        print("⚠️  Warning: Spam model training failed")
    
    # Train phishing detector
    phishing_script = """
import sys
sys.path.append('.')
from ml_models.phishing_classifier.phishing_detector import PhishingDetector

detector = PhishingDetector()
detector.train_model()
detector.save_model('ml_models/phishing_classifier/phishing_detector_model.pkl')
print("Phishing detector trained and saved")
"""
    
    with open("train_phishing_model.py", "w") as f:
        f.write(phishing_script)
    
    if not run_command("python train_phishing_model.py", "Training phishing detection model"):
        print("⚠️  Warning: Phishing model training failed")
    
    # Clean up temporary files
    for temp_file in ["train_spam_model.py", "train_phishing_model.py"]:
        if os.path.exists(temp_file):
            os.remove(temp_file)
    
    return True

def create_sample_data():
    """Create sample data for testing"""
    print("📊 Creating sample data...")
    
    sample_data = {
        "test_urls": [
            "https://www.google.com",
            "https://www.facebook.com",
            "https://secure-login-verify.tk/login",
            "http://192.168.1.100/account/verify"
        ],
        "test_emails": [
            "test@example.com",
            "spam@fake-domain.tk",
            "phishing@malicious-site.ml"
        ]
    }
    
    with open("data/sample_data.json", "w") as f:
        json.dump(sample_data, f, indent=2)
    
    print("✅ Created data/sample_data.json")
    return True

def create_extension_assets():
    """Create placeholder extension assets"""
    print("🎨 Creating extension assets...")
    
    # Create placeholder icons (you should replace these with actual icons)
    icon_sizes = [16, 32, 48, 128]
    
    for size in icon_sizes:
        icon_dir = Path("extension/assets")
        icon_dir.mkdir(parents=True, exist_ok=True)
        
        # Create a simple SVG placeholder
        svg_content = f"""<svg width="{size}" height="{size}" xmlns="http://www.w3.org/2000/svg">
  <rect width="{size}" height="{size}" fill="#007bff"/>
  <text x="{size//2}" y="{size//2}" text-anchor="middle" dy=".3em" fill="white" font-size="{size//4}">P</text>
</svg>"""
        
        with open(f"extension/assets/icon{size}.svg", "w") as f:
            f.write(svg_content)
        
        print(f"✅ Created extension/assets/icon{size}.svg")
    
    return True

def run_tests():
    """Run system tests"""
    print("🧪 Running system tests...")
    
    if not run_command("python test_phishing_detection.py", "Running system tests"):
        print("⚠️  Warning: Some tests failed")
        return False
    
    return True

def print_installation_guide():
    """Print installation guide"""
    print("\n" + "=" * 60)
    print("📖 INSTALLATION GUIDE")
    print("=" * 60)
    
    guide = """
🎯 Phishing Detection System Setup Complete!

📋 Next Steps:

1. 🔑 Configure API Keys:
   - Copy .env.template to .env
   - Add your IPQS API key (optional)

2. 🌐 Load Browser Extension:
   - Open Chrome/Firefox
   - Go to Extensions/Add-ons
   - Enable Developer mode
   - Load unpacked extension
   - Select the 'extension/' folder

3. 🧪 Test the System:
   - Run: python test_phishing_detection.py
   - Check the test results

4. ⚙️  Customize Settings:
   - Edit config/config.json
   - Adjust security levels
   - Configure notifications

5. 🚀 Start Using:
   - The extension will automatically scan URLs
   - Check the popup for current page analysis
   - View statistics and history

📁 Project Structure:
├── extension/          # Browser extension files
├── ml_models/         # Machine learning models
├── utils/             # Utility functions
├── data/              # Sample data and datasets
├── config/            # Configuration files
└── tests/             # Test files

🔧 Configuration Files:
- config/config.json    # Main configuration
- .env                 # Environment variables (create from .env.template)

📚 Documentation:
- README.md            # Project overview
- docs/                # Detailed documentation

🆘 Support:
- Check the README.md for troubleshooting
- Review the test results for any issues
- Ensure all dependencies are installed

Happy phishing detection! 🛡️
"""
    
    print(guide)

def main():
    """Main setup function"""
    print("🚀 Phishing Detection System Setup")
    print("=" * 50)
    
    # Check Python version
    if not check_python_version():
        sys.exit(1)
    
    # Create directories
    if not create_directories():
        print("❌ Failed to create directories")
        sys.exit(1)
    
    # Install dependencies
    if not install_dependencies():
        print("❌ Failed to install dependencies")
        sys.exit(1)
    
    # Download NLTK data
    download_nltk_data()
    
    # Create configuration files
    if not create_config_files():
        print("❌ Failed to create configuration files")
        sys.exit(1)
    
    # Create extension assets
    if not create_extension_assets():
        print("❌ Failed to create extension assets")
        sys.exit(1)
    
    # Create sample data
    if not create_sample_data():
        print("❌ Failed to create sample data")
        sys.exit(1)
    
    # Train models
    train_models()
    
    # Run tests
    run_tests()
    
    # Print installation guide
    print_installation_guide()
    
    print("\n🎉 Setup completed successfully!")
    print("You can now start using the Phishing Detection System.")

if __name__ == "__main__":
    main() 