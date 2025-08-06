"""
Phishing URL Detection Model for Phishing Detection System
Uses machine learning to classify URLs as phishing or legitimate
"""

import pickle
import re
import numpy as np
import pandas as pd
from urllib.parse import urlparse, parse_qs
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from sklearn.preprocessing import StandardScaler
import requests
import socket
import whois
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')

class PhishingDetector:
    def __init__(self, model_path=None):
        """
        Initialize the phishing detector
        
        Args:
            model_path (str): Path to pre-trained model file
        """
        self.model = None
        self.scaler = None
        self.feature_names = None
        self.is_trained = False
        
        # Load pre-trained model if provided
        if model_path:
            self.load_model(model_path)
    
    def extract_url_features(self, url):
        """
        Extract features from URL for phishing detection
        
        Args:
            url (str): Input URL
            
        Returns:
            dict: Dictionary of URL features
        """
        features = {}
        
        try:
            parsed_url = urlparse(url)
        except:
            # If URL parsing fails, return basic features
            return self._get_basic_features(url)
        
        # Basic URL features
        features['url_length'] = len(url)
        features['domain_length'] = len(parsed_url.netloc)
        features['path_length'] = len(parsed_url.path)
        features['query_length'] = len(parsed_url.query)
        
        # Domain features
        features['subdomain_count'] = len(parsed_url.netloc.split('.')) - 1
        features['has_subdomain'] = int(features['subdomain_count'] > 0)
        
        # Protocol features
        features['uses_https'] = int(parsed_url.scheme == 'https')
        features['uses_http'] = int(parsed_url.scheme == 'http')
        
        # Path features
        features['path_depth'] = len([p for p in parsed_url.path.split('/') if p])
        features['has_file_extension'] = int(bool(re.search(r'\.[a-zA-Z]{2,4}$', parsed_url.path)))
        
        # Query features
        features['query_param_count'] = len(parse_qs(parsed_url.query))
        features['has_query_params'] = int(bool(parsed_url.query))
        
        # Character-based features
        features['digit_count'] = sum(c.isdigit() for c in url)
        features['letter_count'] = sum(c.isalpha() for c in url)
        features['special_char_count'] = sum(not c.isalnum() for c in url)
        
        # Ratio features
        features['digit_ratio'] = features['digit_count'] / len(url) if url else 0
        features['letter_ratio'] = features['letter_count'] / len(url) if url else 0
        features['special_char_ratio'] = features['special_char_count'] / len(url) if url else 0
        
        # Suspicious patterns
        features['has_ip_address'] = int(self._is_ip_address(parsed_url.netloc))
        features['has_suspicious_tld'] = int(self._has_suspicious_tld(parsed_url.netloc))
        features['has_suspicious_keywords'] = int(self._has_suspicious_keywords(url))
        features['has_shortened_url'] = int(self._is_shortened_url(parsed_url.netloc))
        
        # Brand impersonation features
        features['brand_impersonation_score'] = self._calculate_brand_impersonation_score(parsed_url.netloc)
        
        # Entropy features
        features['url_entropy'] = self._calculate_entropy(url)
        features['domain_entropy'] = self._calculate_entropy(parsed_url.netloc)
        
        # Additional suspicious indicators
        features['has_redirect'] = int('redirect' in url.lower())
        features['has_login_keywords'] = int(self._has_login_keywords(url))
        features['has_banking_keywords'] = int(self._has_banking_keywords(url))
        features['has_urgent_keywords'] = int(self._has_urgent_keywords(url))
        
        return features
    
    def _get_basic_features(self, url):
        """Get basic features when URL parsing fails"""
        return {
            'url_length': len(url),
            'domain_length': 0,
            'path_length': 0,
            'query_length': 0,
            'subdomain_count': 0,
            'has_subdomain': 0,
            'uses_https': 0,
            'uses_http': 0,
            'path_depth': 0,
            'has_file_extension': 0,
            'query_param_count': 0,
            'has_query_params': 0,
            'digit_count': sum(c.isdigit() for c in url),
            'letter_count': sum(c.isalpha() for c in url),
            'special_char_count': sum(not c.isalnum() for c in url),
            'digit_ratio': sum(c.isdigit() for c in url) / len(url) if url else 0,
            'letter_ratio': sum(c.isalpha() for c in url) / len(url) if url else 0,
            'special_char_ratio': sum(not c.isalnum() for c in url) / len(url) if url else 0,
            'has_ip_address': 0,
            'has_suspicious_tld': 0,
            'has_suspicious_keywords': 0,
            'has_shortened_url': 0,
            'brand_impersonation_score': 0,
            'url_entropy': 0,
            'domain_entropy': 0,
            'has_redirect': 0,
            'has_login_keywords': 0,
            'has_banking_keywords': 0,
            'has_urgent_keywords': 0
        }
    
    def _is_ip_address(self, domain):
        """Check if domain is an IP address"""
        try:
            socket.inet_aton(domain)
            return True
        except socket.error:
            return False
    
    def _has_suspicious_tld(self, domain):
        """Check for suspicious top-level domains"""
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club']
        return any(domain.endswith(tld) for tld in suspicious_tlds)
    
    def _has_suspicious_keywords(self, url):
        """Check for suspicious keywords in URL"""
        suspicious_keywords = [
            'login', 'signin', 'verify', 'secure', 'account', 'banking',
            'update', 'confirm', 'suspended', 'unauthorized', 'security',
            'password', 'credential', 'personal', 'information'
        ]
        url_lower = url.lower()
        return any(keyword in url_lower for keyword in suspicious_keywords)
    
    def _is_shortened_url(self, domain):
        """Check if URL is from a URL shortening service"""
        shorteners = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'is.gd', 'cli.gs',
            'ow.ly', 'su.pr', 'twurl.nl', 'snipurl.com', 'short.to'
        ]
        return any(shortener in domain for shortener in shorteners)
    
    def _calculate_brand_impersonation_score(self, domain):
        """Calculate brand impersonation score"""
        popular_brands = [
            'google', 'facebook', 'amazon', 'microsoft', 'apple', 'netflix',
            'paypal', 'ebay', 'linkedin', 'twitter', 'instagram', 'youtube',
            'github', 'stackoverflow', 'reddit', 'discord', 'slack'
        ]
        
        domain_lower = domain.lower()
        max_score = 0
        
        for brand in popular_brands:
            if brand in domain_lower:
                # Calculate similarity score
                score = len(brand) / len(domain_lower)
                if domain_lower != brand:  # Not exact match
                    score *= 0.8  # Penalty for not exact match
                max_score = max(max_score, score)
        
        return max_score
    
    def _calculate_entropy(self, text):
        """Calculate Shannon entropy of text"""
        if not text:
            return 0
        
        # Count character frequencies
        char_counts = {}
        for char in text:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Calculate entropy
        entropy = 0
        text_length = len(text)
        
        for count in char_counts.values():
            probability = count / text_length
            entropy -= probability * np.log2(probability)
        
        return entropy
    
    def _has_login_keywords(self, url):
        """Check for login-related keywords"""
        login_keywords = ['login', 'signin', 'sign-in', 'logon', 'signon']
        url_lower = url.lower()
        return any(keyword in url_lower for keyword in login_keywords)
    
    def _has_banking_keywords(self, url):
        """Check for banking-related keywords"""
        banking_keywords = ['bank', 'credit', 'card', 'account', 'secure', 'verify']
        url_lower = url.lower()
        return any(keyword in url_lower for keyword in banking_keywords)
    
    def _has_urgent_keywords(self, url):
        """Check for urgent/emergency keywords"""
        urgent_keywords = ['urgent', 'immediate', 'now', 'expires', 'limited', 'suspended']
        url_lower = url.lower()
        return any(keyword in url_lower for keyword in urgent_keywords)
    
    def get_domain_age(self, domain):
        """
        Get domain age in days
        
        Args:
            domain (str): Domain name
            
        Returns:
            int: Domain age in days, -1 if error
        """
        try:
            w = whois.whois(domain)
            if w.creation_date:
                if isinstance(w.creation_date, list):
                    creation_date = w.creation_date[0]
                else:
                    creation_date = w.creation_date
                
                age = (datetime.now() - creation_date).days
                return max(0, age)
        except:
            pass
        
        return -1
    
    def create_training_data(self):
        """
        Create training data with phishing and legitimate URLs
        
        Returns:
            tuple: (urls, labels)
        """
        # Phishing URLs (examples)
        phishing_urls = [
            "http://goo.gl/secure-login-verify-account",
            "https://bit.ly/update-your-banking-info",
            "http://192.168.1.100/login/verify",
            "https://secure-account-verify.tk/login",
            "http://facebook-secure-login.xyz/verify",
            "https://paypal-account-update.ml/secure",
            "http://google-account-suspended.cf/verify",
            "https://amazon-order-confirm.ga/login",
            "http://bank-account-verify.top/secure",
            "https://credit-card-update.club/verify",
            "http://microsoft-security-alert.xyz/login",
            "https://apple-id-verify.tk/secure",
            "http://netflix-account-suspended.ml/verify",
            "https://ebay-security-update.cf/login",
            "http://linkedin-account-verify.ga/secure"
        ]
        
        # Legitimate URLs (examples)
        legitimate_urls = [
            "https://www.google.com/search?q=test",
            "https://www.facebook.com/login",
            "https://www.amazon.com/product/123",
            "https://www.microsoft.com/en-us",
            "https://www.apple.com/support",
            "https://www.netflix.com/watch",
            "https://www.paypal.com/account",
            "https://www.ebay.com/item/123",
            "https://www.linkedin.com/in/username",
            "https://www.twitter.com/home",
            "https://www.instagram.com/explore",
            "https://www.youtube.com/watch?v=123",
            "https://www.github.com/username/repo",
            "https://www.stackoverflow.com/questions",
            "https://www.reddit.com/r/programming"
        ]
        
        # Combine and label
        urls = phishing_urls + legitimate_urls
        labels = [1] * len(phishing_urls) + [0] * len(legitimate_urls)  # 1 for phishing, 0 for legitimate
        
        return urls, labels
    
    def train_model(self, urls=None, labels=None):
        """
        Train the phishing detection model
        
        Args:
            urls (list): List of URL samples
            labels (list): List of labels (1 for phishing, 0 for legitimate)
        """
        if urls is None or labels is None:
            urls, labels = self.create_training_data()
        
        # Extract features
        features_list = []
        for url in urls:
            features = self.extract_url_features(url)
            features_list.append(features)
        
        # Convert to DataFrame
        df = pd.DataFrame(features_list)
        self.feature_names = df.columns.tolist()
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            df, labels, test_size=0.2, random_state=42, stratify=labels
        )
        
        # Scale features
        self.scaler = StandardScaler()
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Train model
        self.model = GradientBoostingClassifier(
            n_estimators=100,
            learning_rate=0.1,
            max_depth=5,
            random_state=42
        )
        
        self.model.fit(X_train_scaled, y_train)
        self.is_trained = True
        
        # Evaluate
        train_score = self.model.score(X_train_scaled, y_train)
        test_score = self.model.score(X_test_scaled, y_test)
        
        print("Phishing detection model trained successfully!")
        print(f"Training accuracy: {train_score:.4f}")
        print(f"Test accuracy: {test_score:.4f}")
        
        # Print feature importance
        feature_importance = self.model.feature_importances_
        importance_df = pd.DataFrame({
            'feature': self.feature_names,
            'importance': feature_importance
        }).sort_values('importance', ascending=False)
        
        print("\nTop 10 most important features:")
        print(importance_df.head(10))
    
    def predict(self, url, return_probability=True):
        """
        Predict if URL is phishing
        
        Args:
            url (str): Input URL
            return_probability (bool): Whether to return probability scores
            
        Returns:
            dict: Prediction results
        """
        if not self.is_trained:
            raise ValueError("Model must be trained before making predictions")
        
        # Extract features
        features = self.extract_url_features(url)
        
        # Convert to array and scale
        feature_array = np.array([list(features.values())])
        feature_array_scaled = self.scaler.transform(feature_array)
        
        # Make prediction
        prediction = self.model.predict(feature_array_scaled)[0]
        probability = self.model.predict_proba(feature_array_scaled)[0]
        
        # Calculate risk score
        risk_score = self.calculate_risk_score(features, probability[1])
        
        result = {
            'is_phishing': bool(prediction),
            'confidence': float(max(probability)),
            'phishing_probability': float(probability[1]),
            'legitimate_probability': float(probability[0]),
            'features': features,
            'risk_score': risk_score,
            'domain_age': self.get_domain_age(urlparse(url).netloc) if url else -1
        }
        
        return result
    
    def calculate_risk_score(self, features, phishing_probability):
        """
        Calculate a risk score based on features and model prediction
        
        Args:
            features (dict): Extracted features
            phishing_probability (float): Model's phishing probability
            
        Returns:
            int: Risk score (0-100)
        """
        # Base score from model probability
        base_score = phishing_probability * 100
        
        # Feature-based adjustments
        feature_score = 0
        
        # High-risk indicators
        if features['has_ip_address']:
            feature_score += 20
        if features['has_suspicious_tld']:
            feature_score += 15
        if features['has_shortened_url']:
            feature_score += 10
        if features['brand_impersonation_score'] > 0.5:
            feature_score += 15
        
        # URL structure indicators
        if features['url_length'] > 100:
            feature_score += 5
        if features['subdomain_count'] > 2:
            feature_score += 8
        if features['query_param_count'] > 5:
            feature_score += 5
        
        # Character-based indicators
        if features['digit_ratio'] > 0.3:
            feature_score += 8
        if features['special_char_ratio'] > 0.2:
            feature_score += 5
        
        # Keyword-based indicators
        if features['has_suspicious_keywords']:
            feature_score += 10
        if features['has_login_keywords']:
            feature_score += 8
        if features['has_banking_keywords']:
            feature_score += 10
        if features['has_urgent_keywords']:
            feature_score += 8
        
        # Combine scores
        final_score = min(100, base_score + feature_score)
        
        return int(final_score)
    
    def evaluate_model(self, test_urls, test_labels):
        """
        Evaluate the model performance
        
        Args:
            test_urls (list): Test URL samples
            test_labels (list): Test labels
            
        Returns:
            dict: Evaluation metrics
        """
        if not self.is_trained:
            raise ValueError("Model must be trained before evaluation")
        
        # Extract features
        features_list = []
        for url in test_urls:
            features = self.extract_url_features(url)
            features_list.append(features)
        
        df = pd.DataFrame(features_list)
        X_test_scaled = self.scaler.transform(df)
        predictions = self.model.predict(X_test_scaled)
        
        accuracy = accuracy_score(test_labels, predictions)
        report = classification_report(test_labels, predictions, output_dict=True)
        
        return {
            'accuracy': accuracy,
            'precision': report['1']['precision'],
            'recall': report['1']['recall'],
            'f1_score': report['1']['f1-score'],
            'classification_report': report
        }
    
    def save_model(self, filepath):
        """
        Save the trained model to file
        
        Args:
            filepath (str): Path to save the model
        """
        if not self.is_trained:
            raise ValueError("Model must be trained before saving")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'feature_names': self.feature_names
        }
        
        with open(filepath, 'wb') as f:
            pickle.dump(model_data, f)
        
        print(f"Model saved to {filepath}")
    
    def load_model(self, filepath):
        """
        Load a trained model from file
        
        Args:
            filepath (str): Path to the model file
        """
        try:
            with open(filepath, 'rb') as f:
                model_data = pickle.load(f)
            
            self.model = model_data['model']
            self.scaler = model_data['scaler']
            self.feature_names = model_data['feature_names']
            self.is_trained = True
            
            print(f"Model loaded from {filepath}")
        except Exception as e:
            print(f"Error loading model: {e}")
    
    def get_feature_importance(self):
        """
        Get feature importance from the trained model
        
        Returns:
            dict: Feature importance scores
        """
        if not self.is_trained:
            raise ValueError("Model must be trained before getting feature importance")
        
        importance_dict = {}
        for i, importance in enumerate(self.model.feature_importances_):
            importance_dict[self.feature_names[i]] = float(importance)
        
        # Sort by importance
        importance_dict = dict(sorted(importance_dict.items(), 
                                    key=lambda x: x[1], reverse=True))
        
        return importance_dict


# Example usage and testing
if __name__ == "__main__":
    # Initialize detector
    detector = PhishingDetector()
    
    # Train model
    detector.train_model()
    
    # Test predictions
    test_urls = [
        "https://secure-login-verify.tk/login",
        "https://www.google.com/search?q=test",
        "http://192.168.1.100/account/verify",
        "https://www.facebook.com/login"
    ]
    
    print("\nTesting phishing detection:")
    for url in test_urls:
        result = detector.predict(url)
        print(f"\nURL: {url}")
        print(f"Phishing: {result['is_phishing']}")
        print(f"Risk Score: {result['risk_score']}")
        print(f"Confidence: {result['confidence']:.2f}")
        print(f"Domain Age: {result['domain_age']} days")
    
    # Save model
    detector.save_model('phishing_detector_model.pkl') 