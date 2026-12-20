import pytest
import sys
from pathlib import Path

# Добавляем корневую папку в PATH, чтобы импортировать функции из analyze_threats
sys.path.append(str(Path(__file__).resolve().parent.parent))

from analyze_threats import calculate_risk_score, get_risk_level

def test_risk_score_boundaries():
    """Тест 1: Границы формулы оценки риска"""
    assert calculate_risk_score(cvss=10, vt_malicious=15, event_count=50) == 1.0
    assert calculate_risk_score(cvss=0, vt_malicious=0, event_count=0) == 0.0

def test_risk_level_classification():
    """Тест 2: Присвоение уровней риска"""
    assert get_risk_level(0.80) == "critical"
    assert get_risk_level(0.60) == "high"
    assert get_risk_level(0.10) == "low"

def test_risk_level_transitions():
    """Тест 3: Проверка пороговых значений"""
    assert get_risk_level(0.75) == "critical"
    assert get_risk_level(0.50) == "high"
    assert get_risk_level(0.25) == "medium"