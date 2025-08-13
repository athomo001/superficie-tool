#!/usr/bin/env python3
"""
Script para ejecutar todos los tests del proyecto.
"""

import unittest
import sys
import os

def run_tests():
    """Ejecuta todos los tests del proyecto."""
    # Descubrir y ejecutar todos los tests
    loader = unittest.TestLoader()
    test_dir = os.path.dirname(os.path.abspath(__file__))
    suite = loader.discover(test_dir, pattern='test_*.py')
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    return result.wasSuccessful()

if __name__ == "__main__":
    print("🧪 Ejecutando tests de Superficie Tool...")
    print("=" * 50)
    
    success = run_tests()
    
    if success:
        print("\n✅ Todos los tests pasaron correctamente")
        sys.exit(0)
    else:
        print("\n❌ Algunos tests fallaron")
        sys.exit(1)
