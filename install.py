#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Script de instalación rápida para Superficie Tool
"""

import subprocess
import sys
import os

def install_package(package):
    """Instala un paquete usando pip"""
    try:
        subprocess.check_call([sys.executable, '-m', 'pip', 'install', package])
        return True
    except subprocess.CalledProcessError:
        return False

def main():
    print("🔧 Instalador de Superficie Tool v2.0")
    print("=====================================")
    
    packages = [
        'requests>=2.25.0',
        'dnspython>=2.1.0', 
        'mmh3>=3.0.0',
        'colorama>=0.4.0'
    ]
    
    print("\n📦 Instalando dependencias...")
    
    success = 0
    for package in packages:
        print(f"   Instalando {package}...")
        if install_package(package):
            print(f"   ✅ {package} instalado correctamente")
            success += 1
        else:
            print(f"   ❌ Error instalando {package}")
    
    print(f"\n📊 Resultado: {success}/{len(packages)} paquetes instalados")
    
    if success == len(packages):
        print("\n🎉 ¡Instalación completada!")
        print("\nPuedes usar la herramienta con:")
        print("   python superficie.py targets.txt")
    else:
        print("\n⚠️  Algunos paquetes no se pudieron instalar")
        print("Intenta instalarlos manualmente:")
        for package in packages:
            print(f"   pip install {package}")

if __name__ == "__main__":
    main()
