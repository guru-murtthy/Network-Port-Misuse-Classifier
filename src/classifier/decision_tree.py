# Classifier Interface for SSH Guardian India

import os
import pickle
import pandas as pd

# Global cached model dictionary
_MODEL_CACHE = None

def load_trained_models():
    """
    Loads and caches the model file containing the DT and RF pipelines.
    """
    global _MODEL_CACHE
    if _MODEL_CACHE is not None:
        return _MODEL_CACHE
        
    model_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        'models', 'trained_model.pkl'
    )
    
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model file not found at {model_path}. Please run model_training.py first.")
        
    with open(model_path, 'rb') as f:
        _MODEL_CACHE = pickle.load(f)
        
    return _MODEL_CACHE

def get_classifier_pipeline(model_type='rf'):
    """
    Returns the selected classifier pipeline (either 'rf' or 'dt').
    """
    models = load_trained_models()
    if model_type == 'rf':
        return models['rf_pipeline']
    elif model_type == 'dt':
        return models['dt_pipeline']
    else:
        raise ValueError("Invalid model_type. Choose 'rf' or 'dt'.")

def get_rules():
    """
    Returns the decision tree rules extracted during training.
    """
    models = load_trained_models()
    return models.get('dt_rules', "No rules generated.")

def get_feature_names():
    """
    Returns the exact feature names required by the classifiers.
    """
    models = load_trained_models()
    return models['feature_cols']

def classify_connection(engineered_df, model_type='rf'):
    """
    Runs classification on engineered features.
    Returns:
      prediction: str (e.g. 'normal', 'brute_force', etc.)
      confidence: float (0.0 to 100.0)
    """
    pipeline = get_classifier_pipeline(model_type)
    feature_cols = get_feature_names()
    
    # Ensure dataframe matches feature columns exactly
    X = engineered_df[feature_cols]
    
    pred = pipeline.predict(X)[0]
    probs = pipeline.predict_proba(X)[0]
    
    # Get index of prediction label in classes
    class_idx = list(pipeline.classes_).index(pred)
    confidence = float(probs[class_idx] * 100.0)
    
    return pred, confidence
