#!/usr/bin/env python3
# Script para probar la agrupación por dominio padre

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.common import group_domains_by_parent, format_domain_groups

# Test de agrupación
test_domains = [
    "unab.cl",
    "alumniunab.cl", 
    "portal.unab.cl",
    "biblioteca.unab.cl",
    "google.com",
    "mail.google.com",
    "drive.google.com",
    "github.com",
    "api.github.com",
    "gist.github.com"
]

if __name__ == "__main__":
    print("🧪 Prueba de agrupación por dominio padre:")
    print()
    
    groups = group_domains_by_parent(test_domains)
    lines = format_domain_groups(groups)
    
    for line in lines:
        print(line)
