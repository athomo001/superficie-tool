#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import subprocess
import importlib
import os
from typing import Dict, List, Tuple

class DependencyManager:
    """Gestiona la instalación automática de dependencias"""
    
    REQUIRED_PACKAGES = {
        'requests': 'requests>=2.25.0'
    }
    
    OPTIONAL_PACKAGES = {
        'dns.resolver': 'dnspython>=2.1.0',
        'mmh3': 'mmh3>=3.0.0',
        'colorama': 'colorama>=0.4.0'
    }
    
    def __init__(self):
        self.available_packages = {}
        self._check_packages()
    
    def _check_packages(self):
        """Verifica qué paquetes están disponibles"""
        all_packages = {**self.REQUIRED_PACKAGES, **self.OPTIONAL_PACKAGES}
        
        for import_name, package_spec in all_packages.items():
            try:
                importlib.import_module(import_name)
                self.available_packages[import_name] = True
            except ImportError:
                self.available_packages[import_name] = False
    
    def install_package(self, package_spec: str) -> bool:
        """Instala un paquete usando pip"""
        try:
            subprocess.check_call([
                sys.executable, '-m', 'pip', 'install', package_spec
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except subprocess.CalledProcessError:
            return False
    
    def ensure_required_dependencies(self) -> bool:
        """Asegura que las dependencias requeridas estén instaladas"""
        missing_required = []
        
        for import_name, package_spec in self.REQUIRED_PACKAGES.items():
            if not self.available_packages.get(import_name, False):
                missing_required.append((import_name, package_spec))
        
        if not missing_required:
            return True
        
        print("🔧 Instalando dependencias requeridas...")
        for import_name, package_spec in missing_required:
            print(f"   Instalando {package_spec}...")
            if self.install_package(package_spec):
                print(f"   ✅ {package_spec} instalado correctamente")
                self.available_packages[import_name] = True
            else:
                print(f"   ❌ Error instalando {package_spec}")
                return False
        
        return True
    
    def install_optional_dependencies(self) -> Dict[str, bool]:
        """Instala dependencias opcionales"""
        results = {}
        
        print("🔧 Instalando dependencias opcionales...")
        for import_name, package_spec in self.OPTIONAL_PACKAGES.items():
            if not self.available_packages.get(import_name, False):
                print(f"   Instalando {package_spec}...")
                if self.install_package(package_spec):
                    print(f"   ✅ {package_spec} instalado correctamente")
                    self.available_packages[import_name] = True
                    results[import_name] = True
                else:
                    print(f"   ⚠️  No se pudo instalar {package_spec}")
                    results[import_name] = False
            else:
                results[import_name] = True
        
        return results
    
    def get_missing_optional(self) -> List[str]:
        """Obtiene lista de dependencias opcionales faltantes"""
        missing = []
        for import_name, package_spec in self.OPTIONAL_PACKAGES.items():
            if not self.available_packages.get(import_name, False):
                missing.append(package_spec)
        return missing
    
    def is_available(self, import_name: str) -> bool:
        """Verifica si un paquete está disponible"""
        return self.available_packages.get(import_name, False)

# Instancia global
dep_manager = DependencyManager()
