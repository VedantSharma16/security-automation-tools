"""sigma-hunt: a from-scratch Sigma rule engine with a detection-as-code test harness."""

from sigmahunt.engine import Alert, DetectionEngine, read_events
from sigmahunt.rule import SigmaRule, SigmaRuleError, load_rules, parse_rule

__version__ = "0.1.0"
__all__ = ["Alert", "DetectionEngine", "SigmaRule", "SigmaRuleError", "load_rules", "parse_rule", "read_events", "__version__"]
