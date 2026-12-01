"""sigma-hunt: a dependency-light Sigma rule engine for log hunting and detection-as-code."""

from .engine import Alert, Engine, read_jsonl
from .errors import RuleError
from .rules import CorrelationRule, Rule, RuleSet, load_rules

__all__ = ["Alert", "Engine", "read_jsonl", "RuleError", "CorrelationRule", "Rule", "RuleSet", "load_rules"]
__version__ = "0.1.0"
