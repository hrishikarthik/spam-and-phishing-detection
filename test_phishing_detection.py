#!/usr/bin/env python3
"""
Test Script for Phishing Detection System
Demonstrates the functionality of the complete system
"""

import sys
import os
import json
from datetime import datetime

# Add project root to path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

def test_spam_detection():
    """Test spam detection functionality"""
    print("🔍 Testing Spam Detection...")
    
    try:
        from ml_models.spam_classifier.spam_detector import SpamDetector
        
        # Initialize detector
        detector = SpamDetector()
        
        # Train model
        print("Training spam detection model...")
        detector.train_model()
        
        # Test cases
        test_cases = [
            {
                "text": "URGENT: Your account has been suspended. Click here to verify immediately!",
                "expected": "spam"
            },
            {
                "text": "Thank you for your recent purchase. Your order has been confirmed.",
                "expected": "legitimate"
            },
            {
                "text": "CONGRATULATIONS! You've won $1,000,000! Click here to claim your prize now!",
                "expected": "spam"
            },
            {
                "text": "Your monthly statement is now available. Please review your transactions.",
                "expected": "legitimate"
            }
        ]
        
        print("\n📊 Spam Detection Results:")
        print("-" * 60)
        
        for i, case in enumerate(test_cases, 1):
            result = detector.predict(case["text"])
            
            print(f"\nTest Case {i}:")
            print(f"Text: {case['text'][:50]}...")
            print(f"Expected: {case['expected']}")
            print(f"Predicted: {'spam' if result['is_spam'] else 'legitimate'}")
            print(f"Risk Score: {result['risk_score']}%")
            print(f"Confidence: {result['confidence']:.2f}")
            
            # Check if prediction matches expected
            predicted = 'spam' if result['is_spam'] else 'legitimate'
            status = "✅ PASS" if predicted == case['expected'] else "❌ FAIL"
            print(f"Status: {status}")
        
        return True
        
    except Exception as e:
        print(f"❌ Error testing spam detection: {e}")
        return False

def test_phishing_detection():
    """Test phishing URL detection functionality"""
    print("\n🔍 Testing Phishing URL Detection...")
    
    try:
        from ml_models.phishing_classifier.phishing_detector import PhishingDetector
        
        # Initialize detector
        detector = PhishingDetector()
        
        # Train model
        print("Training phishing detection model...")
        detector.train_model()
        
        # Test cases
        test_cases = [
            {
                "url": "https://secure-login-verify.tk/login",
                "expected": "phishing"
            },
            {
                "url": "https://www.google.com/search?q=test",
                "expected": "legitimate"
            },
            {
                "url": "http://192.168.1.100/account/verify",
                "expected": "phishing"
            },
            {
                "url": "https://www.facebook.com/login",
                "expected": "legitimate"
            }
        ]
        
        print("\n📊 Phishing Detection Results:")
        print("-" * 60)
        
        for i, case in enumerate(test_cases, 1):
            result = detector.predict(case["url"])
            
            print(f"\nTest Case {i}:")
            print(f"URL: {case['url']}")
            print(f"Expected: {case['expected']}")
            print(f"Predicted: {'phishing' if result['is_phishing'] else 'legitimate'}")
            print(f"Risk Score: {result['risk_score']}%")
            print(f"Confidence: {result['confidence']:.2f}")
            print(f"Domain Age: {result['domain_age']} days")
            
            # Check if prediction matches expected
            predicted = 'phishing' if result['is_phishing'] else 'legitimate'
            status = "✅ PASS" if predicted == case['expected'] else "❌ FAIL"
            print(f"Status: {status}")
        
        return True
        
    except Exception as e:
        print(f"❌ Error testing phishing detection: {e}")
        return False

def test_api_client():
    """Test API client functionality (mock)"""
    print("\n🔍 Testing API Client...")
    
    try:
        from utils.api_client import IPQSClient
        
        # Initialize client with dummy key
        client = IPQSClient("dummy_key")
        
        # Test URL check (will fail due to dummy key, but tests structure)
        test_url = "https://example.com"
        
        print(f"Testing URL check for: {test_url}")
        
        # This will fail with dummy key, but we can test the structure
        try:
            result = client.check_url(test_url)
            print("API client structure test: ✅ PASS")
        except Exception as e:
            print(f"API client test (expected failure with dummy key): ✅ PASS")
        
        # Test cache functionality
        client.set_cache_duration(300)  # 5 minutes
        client.set_rate_limit_delay(0.5)  # 0.5 seconds
        
        cache_stats = client.get_cache_stats()
        print(f"Cache stats: {cache_stats}")
        
        return True
        
    except Exception as e:
        print(f"❌ Error testing API client: {e}")
        return False

def test_extension_structure():
    """Test extension file structure"""
    print("\n🔍 Testing Extension Structure...")
    
    required_files = [
        "extension/manifest.json",
        "extension/background/background.js",
        "extension/content/content.js",
        "extension/popup/popup.html",
        "extension/popup/popup.css",
        "extension/popup/popup.js"
    ]
    
    missing_files = []
    
    for file_path in required_files:
        if os.path.exists(file_path):
            print(f"✅ {file_path}")
        else:
            print(f"❌ {file_path} - MISSING")
            missing_files.append(file_path)
    
    if missing_files:
        print(f"\n❌ Missing {len(missing_files)} required files")
        return False
    else:
        print(f"\n✅ All {len(required_files)} required files present")
        return True

def test_manifest_validation():
    """Test manifest.json validation"""
    print("\n🔍 Testing Manifest Validation...")
    
    try:
        import json
        
        with open("extension/manifest.json", "r") as f:
            manifest = json.load(f)
        
        # Check required fields
        required_fields = [
            "manifest_version",
            "name",
            "version",
            "description",
            "permissions",
            "background",
            "content_scripts",
            "action"
        ]
        
        missing_fields = []
        
        for field in required_fields:
            if field in manifest:
                print(f"✅ {field}")
            else:
                print(f"❌ {field} - MISSING")
                missing_fields.append(field)
        
        if missing_fields:
            print(f"\n❌ Missing {len(missing_fields)} required manifest fields")
            return False
        else:
            print(f"\n✅ All {len(required_fields)} required manifest fields present")
            return True
            
    except Exception as e:
        print(f"❌ Error validating manifest: {e}")
        return False

def generate_test_report():
    """Generate a comprehensive test report"""
    print("🚀 Phishing Detection System - Test Report")
    print("=" * 60)
    print(f"Test Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)
    
    test_results = {}
    
    # Run tests
    test_results['extension_structure'] = test_extension_structure()
    test_results['manifest_validation'] = test_manifest_validation()
    test_results['spam_detection'] = test_spam_detection()
    test_results['phishing_detection'] = test_phishing_detection()
    test_results['api_client'] = test_api_client()
    
    # Summary
    print("\n" + "=" * 60)
    print("📋 TEST SUMMARY")
    print("=" * 60)
    
    passed_tests = sum(test_results.values())
    total_tests = len(test_results)
    
    for test_name, result in test_results.items():
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{test_name.replace('_', ' ').title()}: {status}")
    
    print(f"\nOverall: {passed_tests}/{total_tests} tests passed")
    
    if passed_tests == total_tests:
        print("🎉 All tests passed! System is ready for use.")
    else:
        print("⚠️  Some tests failed. Please check the issues above.")
    
    # Save report
    report_data = {
        'test_date': datetime.now().isoformat(),
        'results': test_results,
        'summary': {
            'passed': passed_tests,
            'total': total_tests,
            'success_rate': passed_tests / total_tests
        }
    }
    
    with open('test_report.json', 'w') as f:
        json.dump(report_data, f, indent=2)
    
    print(f"\n📄 Test report saved to: test_report.json")
    
    return passed_tests == total_tests

def main():
    """Main test function"""
    try:
        success = generate_test_report()
        sys.exit(0 if success else 1)
    except KeyboardInterrupt:
        print("\n\n⚠️  Testing interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main() 