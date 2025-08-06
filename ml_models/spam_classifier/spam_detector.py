"""
Spam Detection Model for Phishing Detection System
Uses machine learning to classify text content as spam or legitimate
"""

import pickle
import re
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from sklearn.pipeline import Pipeline
import nltk
from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize
from nltk.stem import WordNetLemmatizer
import warnings
warnings.filterwarnings('ignore')

class SpamDetector:
    def __init__(self, model_path=None):
        """
        Initialize the spam detector
        
        Args:
            model_path (str): Path to pre-trained model file
        """
        self.model = None
        self.vectorizer = None
        self.pipeline = None
        self.feature_names = None
        self.is_trained = False
        
        # Download required NLTK data
        try:
            nltk.data.find('tokenizers/punkt')
        except LookupError:
            nltk.download('punkt')
        
        try:
            nltk.data.find('corpora/stopwords')
        except LookupError:
            nltk.download('stopwords')
        
        try:
            nltk.data.find('corpora/wordnet')
        except LookupError:
            nltk.download('wordnet')
        
        # Initialize text preprocessing
        self.stop_words = set(stopwords.words('english'))
        self.lemmatizer = WordNetLemmatizer()
        
        # Load pre-trained model if provided
        if model_path:
            self.load_model(model_path)
    
    def preprocess_text(self, text):
        """
        Preprocess text for feature extraction
        
        Args:
            text (str): Input text
            
        Returns:
            str: Preprocessed text
        """
        if not isinstance(text, str):
            return ""
        
        # Convert to lowercase
        text = text.lower()
        
        # Remove URLs
        text = re.sub(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', 'URL', text)
        
        # Remove email addresses
        text = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', 'EMAIL', text)
        
        # Remove phone numbers
        text = re.sub(r'\b\d{3}[-.]?\d{3}[-.]?\d{4}\b', 'PHONE', text)
        
        # Remove special characters and numbers
        text = re.sub(r'[^a-zA-Z\s]', ' ', text)
        
        # Tokenize
        tokens = word_tokenize(text)
        
        # Remove stopwords and lemmatize
        tokens = [self.lemmatizer.lemmatize(token) for token in tokens 
                 if token not in self.stop_words and len(token) > 2]
        
        return ' '.join(tokens)
    
    def extract_features(self, text):
        """
        Extract features from text
        
        Args:
            text (str): Input text
            
        Returns:
            dict: Dictionary of features
        """
        features = {}
        
        # Text length features
        features['text_length'] = len(text)
        features['word_count'] = len(text.split())
        features['avg_word_length'] = np.mean([len(word) for word in text.split()]) if text.split() else 0
        
        # Character features
        features['uppercase_ratio'] = sum(1 for c in text if c.isupper()) / len(text) if text else 0
        features['digit_ratio'] = sum(1 for c in text if c.isdigit()) / len(text) if text else 0
        features['special_char_ratio'] = sum(1 for c in text if not c.isalnum() and not c.isspace()) / len(text) if text else 0
        
        # Spam indicators
        spam_keywords = [
            'urgent', 'limited time', 'act now', 'click here', 'free', 'winner',
            'congratulations', 'lottery', 'prize', 'money', 'bank', 'account',
            'verify', 'confirm', 'suspended', 'unauthorized', 'security',
            'update', 'password', 'login', 'signin', 'credit card', 'ssn'
        ]
        
        text_lower = text.lower()
        features['spam_keyword_count'] = sum(1 for keyword in spam_keywords if keyword in text_lower)
        features['spam_keyword_ratio'] = features['spam_keyword_count'] / max(features['word_count'], 1)
        
        # Urgency indicators
        urgency_words = ['urgent', 'immediate', 'now', 'today', 'expires', 'limited']
        features['urgency_count'] = sum(1 for word in urgency_words if word in text_lower)
        
        # Grammar and spelling indicators
        features['exclamation_count'] = text.count('!')
        features['question_count'] = text.count('?')
        features['caps_lock_sequences'] = len(re.findall(r'[A-Z]{3,}', text))
        
        return features
    
    def create_training_data(self):
        """
        Create training data with spam and legitimate examples
        
        Returns:
            tuple: (texts, labels)
        """
        # Spam examples
        spam_texts = [
            "URGENT: Your account has been suspended. Click here to verify immediately!",
            "CONGRATULATIONS! You've won $1,000,000! Click here to claim your prize now!",
            "Limited time offer! Act now to get 50% off. Don't miss this opportunity!",
            "Your bank account needs verification. Please update your information immediately.",
            "Free iPhone! Click here to claim your free gift. Limited time only!",
            "Your password has expired. Click here to reset it now or lose access forever.",
            "You've been selected for a special offer. Claim your free money now!",
            "Security alert: Unauthorized access detected. Verify your account immediately.",
            "Your credit card has been charged $500. Click here to dispute this charge.",
            "You've won the lottery! Send your bank details to claim your prize.",
            "Your SSN has been compromised. Click here to secure your identity now.",
            "Limited time: Get rich quick scheme. Invest now and double your money!",
            "Your email account will be deleted. Click here to keep it active.",
            "You've been chosen for a secret government program. Send your details.",
            "Free gift card! Click here to claim your $100 Amazon gift card now!"
        ]
        
        # Legitimate examples
        legitimate_texts = [
            "Thank you for your recent purchase. Your order has been confirmed.",
            "Your monthly statement is now available. Please review your transactions.",
            "Welcome to our newsletter. Here are this week's updates and news.",
            "Your appointment has been scheduled for tomorrow at 2:00 PM.",
            "Thank you for contacting customer support. We'll respond within 24 hours.",
            "Your password was successfully changed. If this wasn't you, contact us.",
            "Your account balance is $1,234.56. Thank you for banking with us.",
            "Your order #12345 has been shipped. Track your package here.",
            "Welcome to our service. Here's how to get started with your account.",
            "Your subscription has been renewed. Thank you for your continued support.",
            "Your payment has been processed successfully. Thank you for your business.",
            "Your account has been created. Please verify your email address.",
            "Your request has been submitted. We'll review and respond shortly.",
            "Your profile has been updated. Thank you for keeping your information current.",
            "Your login was successful. Welcome back to your account."
        ]
        
        # Combine and label
        texts = spam_texts + legitimate_texts
        labels = [1] * len(spam_texts) + [0] * len(legitimate_texts)  # 1 for spam, 0 for legitimate
        
        return texts, labels
    
    def train_model(self, texts=None, labels=None):
        """
        Train the spam detection model
        
        Args:
            texts (list): List of text samples
            labels (list): List of labels (1 for spam, 0 for legitimate)
        """
        if texts is None or labels is None:
            texts, labels = self.create_training_data()
        
        # Preprocess texts
        processed_texts = [self.preprocess_text(text) for text in texts]
        
        # Create pipeline
        self.pipeline = Pipeline([
            ('tfidf', TfidfVectorizer(
                max_features=1000,
                ngram_range=(1, 2),
                min_df=2,
                max_df=0.95
            )),
            ('classifier', RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42
            ))
        ])
        
        # Train the model
        self.pipeline.fit(processed_texts, labels)
        self.is_trained = True
        
        # Store feature names
        self.feature_names = self.pipeline.named_steps['tfidf'].get_feature_names_out()
        
        print("Spam detection model trained successfully!")
        print(f"Training accuracy: {self.pipeline.score(processed_texts, labels):.4f}")
    
    def predict(self, text, return_probability=True):
        """
        Predict if text is spam
        
        Args:
            text (str): Input text
            return_probability (bool): Whether to return probability scores
            
        Returns:
            dict: Prediction results
        """
        if not self.is_trained:
            raise ValueError("Model must be trained before making predictions")
        
        # Preprocess text
        processed_text = self.preprocess_text(text)
        
        # Make prediction
        prediction = self.pipeline.predict([processed_text])[0]
        probability = self.pipeline.predict_proba([processed_text])[0]
        
        # Extract features for additional analysis
        features = self.extract_features(text)
        
        result = {
            'is_spam': bool(prediction),
            'confidence': float(max(probability)),
            'spam_probability': float(probability[1]),
            'legitimate_probability': float(probability[0]),
            'features': features,
            'risk_score': self.calculate_risk_score(features, probability[1])
        }
        
        return result
    
    def calculate_risk_score(self, features, spam_probability):
        """
        Calculate a risk score based on features and model prediction
        
        Args:
            features (dict): Extracted features
            spam_probability (float): Model's spam probability
            
        Returns:
            int: Risk score (0-100)
        """
        # Base score from model probability
        base_score = spam_probability * 100
        
        # Feature-based adjustments
        feature_score = 0
        
        # Text length adjustments
        if features['text_length'] < 50:
            feature_score += 10  # Very short texts are suspicious
        elif features['text_length'] > 1000:
            feature_score += 5   # Very long texts might be spam
        
        # Spam keyword adjustments
        feature_score += features['spam_keyword_count'] * 5
        
        # Urgency adjustments
        feature_score += features['urgency_count'] * 8
        
        # Grammar and style adjustments
        feature_score += features['exclamation_count'] * 3
        feature_score += features['caps_lock_sequences'] * 5
        
        # Character ratio adjustments
        if features['uppercase_ratio'] > 0.3:
            feature_score += 10
        if features['digit_ratio'] > 0.2:
            feature_score += 5
        if features['special_char_ratio'] > 0.1:
            feature_score += 5
        
        # Combine scores
        final_score = min(100, base_score + feature_score)
        
        return int(final_score)
    
    def evaluate_model(self, test_texts, test_labels):
        """
        Evaluate the model performance
        
        Args:
            test_texts (list): Test text samples
            test_labels (list): Test labels
            
        Returns:
            dict: Evaluation metrics
        """
        if not self.is_trained:
            raise ValueError("Model must be trained before evaluation")
        
        processed_texts = [self.preprocess_text(text) for text in test_texts]
        predictions = self.pipeline.predict(processed_texts)
        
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
            'pipeline': self.pipeline,
            'feature_names': self.feature_names,
            'stop_words': self.stop_words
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
            
            self.pipeline = model_data['pipeline']
            self.feature_names = model_data['feature_names']
            self.stop_words = model_data['stop_words']
            self.is_trained = True
            
            print(f"Model loaded from {filepath}")
        except Exception as e:
            print(f"Error loading model: {e}")
    
    def get_feature_importance(self, text):
        """
        Get feature importance for a given text
        
        Args:
            text (str): Input text
            
        Returns:
            dict: Feature importance scores
        """
        if not self.is_trained:
            raise ValueError("Model must be trained before getting feature importance")
        
        processed_text = self.preprocess_text(text)
        
        # Get TF-IDF features
        tfidf_features = self.pipeline.named_steps['tfidf'].transform([processed_text])
        
        # Get feature importance from Random Forest
        feature_importance = self.pipeline.named_steps['classifier'].feature_importances_
        
        # Create feature importance dictionary
        importance_dict = {}
        for i, importance in enumerate(feature_importance):
            if tfidf_features[0, i] > 0:  # Only include features present in the text
                feature_name = self.feature_names[i]
                importance_dict[feature_name] = float(importance * tfidf_features[0, i])
        
        # Sort by importance
        importance_dict = dict(sorted(importance_dict.items(), 
                                    key=lambda x: x[1], reverse=True))
        
        return importance_dict


# Example usage and testing
if __name__ == "__main__":
    # Initialize detector
    detector = SpamDetector()
    
    # Train model
    detector.train_model()
    
    # Test predictions
    test_texts = [
        "URGENT: Your account has been suspended. Click here to verify!",
        "Thank you for your recent purchase. Your order has been confirmed.",
        "CONGRATULATIONS! You've won $1,000,000! Click here to claim!",
        "Your monthly statement is now available. Please review your transactions."
    ]
    
    print("\nTesting spam detection:")
    for text in test_texts:
        result = detector.predict(text)
        print(f"\nText: {text[:50]}...")
        print(f"Spam: {result['is_spam']}")
        print(f"Risk Score: {result['risk_score']}")
        print(f"Confidence: {result['confidence']:.2f}")
    
    # Save model
    detector.save_model('spam_detector_model.pkl') 