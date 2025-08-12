#!/usr/bin/env python3
# Script para probar solo el menú actualizado

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from superficie import show_menu

if __name__ == "__main__":
    print("🧪 Prueba del menú actualizado:")
    print()
    show_menu()
