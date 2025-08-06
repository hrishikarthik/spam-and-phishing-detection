#!/usr/bin/env python3
"""
Test script to verify the minimal setup works correctly
"""

def test_imports():
    """Test if all required packages can be imported"""
    print("🔍 Testing package imports...")
    
    try:
        import numpy as np
        print("✅ NumPy imported successfully")
        
        import pandas as pd
        print("✅ Pandas imported successfully")
        
        from sklearn.ensemble import RandomForestClassifier
        print("✅ scikit-learn imported successfully")
        
        import requests
        print("✅ Requests imported successfully")
        
        from bs4 import BeautifulSoup
        print("✅ BeautifulSoup imported successfully")
        
        import cryptography
        print("✅ Cryptography imported successfully")
        
        import nltk
        print("✅ NLTK imported successfully")
        
        return True
        
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False

def test_basic_functionality():
    """Test basic functionality of key packages"""
    print("\n🔍 Testing basic functionality...")
    
    try:
        # Test NumPy
        import numpy as np
        arr = np.array([1, 2, 3, 4, 5])
        print(f"✅ NumPy array: {arr}")
        
        # Test Pandas
        import pandas as pd
        df = pd.DataFrame({'A': [1, 2, 3], 'B': [4, 5, 6]})
        print(f"✅ Pandas DataFrame:\n{df}")
        
        # Test scikit-learn
        from sklearn.ensemble import RandomForestClassifier
        clf = RandomForestClassifier(n_estimators=10, random_state=42)
        X = [[1, 2], [3, 4], [5, 6]]
        y = [0, 1, 0]
        clf.fit(X, y)
        prediction = clf.predict([[2, 3]])
        print(f"✅ scikit-learn prediction: {prediction}")
        
        # Test Requests
        import requests
        response = requests.get('https://httpbin.org/get', timeout=5)
        print(f"✅ Requests status: {response.status_code}")
        
        # Test BeautifulSoup
        from bs4 import BeautifulSoup
        html = "<html><body><h1>Test</h1></body></html>"
        soup = BeautifulSoup(html, 'html.parser')
        title = soup.find('h1').text
        print(f"✅ BeautifulSoup parsing: {title}")
        
        return True
        
    except Exception as e:
        print(f"❌ Functionality test failed: {e}")
        return False

def test_phishing_detection_components():
    """Test components needed for phishing detection"""
    print("\n🔍 Testing phishing detection components...")
    
    try:
        # Test URL parsing
        from urllib.parse import urlparse
        url = "https://www.example.com/path?param=value"
        parsed = urlparse(url)
        print(f"✅ URL parsing: {parsed.netloc}")
        
        # Test regex for suspicious patterns
        import re
        suspicious_patterns = [
            r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}',  # IP addresses
            r'(login|signin|verify|secure|account|banking)',     # Suspicious keywords
        ]
        
        test_url = "http://192.168.1.100/login/verify"
        for pattern in suspicious_patterns:
            if re.search(pattern, test_url, re.IGNORECASE):
                print(f"✅ Regex pattern detection: {pattern}")
        
        # Test text preprocessing
        import nltk
        try:
            nltk.data.find('tokenizers/punkt')
        except LookupError:
            print("⚠️  NLTK data not downloaded (will download on first use)")
        
        # Test feature extraction
        def extract_basic_features(text):
            return {
                'length': len(text),
                'word_count': len(text.split()),
                'has_urgent_words': any(word in text.lower() for word in ['urgent', 'immediate', 'now']),
                'has_suspicious_words': any(word in text.lower() for word in ['login', 'verify', 'account'])
            }
        
        test_text = "URGENT: Your account needs verification. Click here now!"
        features = extract_basic_features(test_text)
        print(f"✅ Feature extraction: {features}")
        
        return True
        
    except Exception as e:
        print(f"❌ Phishing detection test failed: {e}")
        return False

def main():
    """Main test function"""
    print("🚀 Phishing Detection System - Setup Verification")
    print("=" * 50)
    
    # Test imports
    imports_ok = test_imports()
    
    if imports_ok:
        # Test functionality
        functionality_ok = test_basic_functionality()
        
        if functionality_ok:
            # Test phishing detection components
            phishing_ok = test_phishing_detection_components()
            
            if phishing_ok:
                print("\n🎉 All tests passed! Your setup is ready for phishing detection.")
                print("\n📋 Next steps:")
                print("1. Run: python setup.py")
                print("2. Load the browser extension")
                print("3. Start detecting phishing attempts!")
            else:
                print("\n⚠️  Some phishing detection components failed.")
        else:
            print("\n❌ Basic functionality tests failed.")
    else:
        print("\n❌ Package import tests failed.")
        print("Please check your installation and try again.")

if __name__ == "__main__":
    main() 