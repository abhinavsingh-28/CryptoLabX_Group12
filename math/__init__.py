"""
CryptoLabX Math Utilities Package.
Extends Python's standard library 'math' module with project mathematical utilities
while preserving full access to all standard library math functions.
"""

import os
import sys

# Extend built-in math module __path__ to allow submodules (e.g. math.prime_generation)
if "math" in sys.modules and not hasattr(sys.modules["math"], "__path__"):
    sys.modules["math"].__path__ = [os.path.dirname(os.path.abspath(__file__))]
