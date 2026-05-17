from vibeshield.analyzers.secrets import SecretsAnalyzer
from vibeshield.analyzers.auth import AuthAnalyzer
from vibeshield.analyzers.deps import DepsAnalyzer

ALL_ANALYZERS = [
    SecretsAnalyzer,
    AuthAnalyzer,
    DepsAnalyzer,
]
