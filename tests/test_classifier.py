# Unit Tests for SSH Guardian India Classifier

import unittest
import os
import sys
import pandas as pd

# Ensure source package is importable
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.classifier.feature_engineering import get_country_by_ip, engineer_features
from src.classifier.decision_tree import load_trained_models, classify_connection

class TestClassifier(unittest.TestCase):
    
    def test_country_mapping(self):
        """Tests that offline IP mapping classifies domestic/private traffic correctly."""
        self.assertEqual(get_country_by_ip('192.168.1.1'), 'IN')
        self.assertEqual(get_country_by_ip('10.0.0.10'), 'IN')
        self.assertEqual(get_country_by_ip('127.0.0.1'), 'IN')
        
    def test_feature_engineering(self):
        """Tests that raw log objects are successfully engineered into model features."""
        raw_data = pd.DataFrame([{
            'src_ip': '192.168.1.100',
            'auth_attempts': 2,
            'auth_success': True,
            'session_duration': 600,
            'bytes_sent': 50000,
            'bytes_received': 100000,
            'hour_of_day': 14,
            'unique_usernames': 1
        }])
        
        feat_df = engineer_features(raw_data)
        
        # Verify columns exist
        expected_cols = [
            'is_suspicious_country', 'is_off_hours', 'high_auth_attempts',
            'many_usernames', 'large_transfer', 'auth_failed', 'attack_rate'
        ]
        for col in expected_cols:
            self.assertIn(col, feat_df.columns)
            
        # Verify values
        self.assertEqual(feat_df.loc[0, 'is_suspicious_country'], 0)
        self.assertEqual(feat_df.loc[0, 'is_off_hours'], 0) # 14 is working hours (9-18)
        self.assertEqual(feat_df.loc[0, 'high_auth_attempts'], 0)
        self.assertEqual(feat_df.loc[0, 'auth_failed'], 0)
        
    def test_model_loading_and_inference(self):
        """Tests that the trained Random Forest and Decision Tree models load and evaluate inputs correctly."""
        try:
            models = load_trained_models()
            self.assertIn('dt_pipeline', models)
            self.assertIn('rf_pipeline', models)
            
            # Simulated brute force feature row
            test_row = pd.DataFrame([{
                'auth_attempts': 80.0,
                'session_duration': 15.0,
                'bytes_sent': 1000.0,
                'bytes_received': 1500.0,
                'unique_usernames': 1.0,
                'is_suspicious_country': 1,
                'is_off_hours': 1,
                'high_auth_attempts': 1,
                'many_usernames': 0,
                'large_transfer': 0,
                'auth_failed': 1,
                'attack_rate': 5.0
            }])
            
            # Predict
            pred, conf = classify_connection(test_row, model_type='rf')
            self.assertEqual(pred, 'brute_force')
            self.assertGreaterEqual(conf, 50.0)
            
        except FileNotFoundError:
            self.fail("Trained model file models/trained_model.pkl not found. Run training script first.")

if __name__ == '__main__':
    unittest.main()
