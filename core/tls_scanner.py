#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import socket
import ssl
import time
import datetime
from typing import List, Optional, Dict
from config import Config
from utils.common import append_to_unified_output, print_progress

def get_tls_cert_info(host: str, port: int = 443, timeout: int = None) -> Optional[Dict]:
    """Obtiene información del certificado TLS"""
    if timeout is None:
        timeout = Config.TLS_TIMEOUT
    
    try:
        context = ssl.create_default_context()
        
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        
        # Extraer información relevante
        subject = cert.get("subject")
        issuer = cert.get("issuer")
        not_before = cert.get("notBefore")
        not_after = cert.get("notAfter")
        
        # Convertir fechas
        date_format = "%b %d %H:%M:%S %Y %Z"
        try:
            not_before_dt = datetime.datetime.strptime(not_before, date_format) if not_before else None
            not_after_dt = datetime.datetime.strptime(not_after, date_format) if not_after else None
            
            # Calcular días hasta expiración
            days_to_expire = None
            if not_after_dt:
                days_to_expire = (not_after_dt - datetime.datetime.utcnow()).days
        except ValueError:
            not_before_dt = not_after_dt = None
            days_to_expire = None
        
        # Extraer nombres del certificado
        subject_cn = None
        issuer_cn = None
        
        if subject:
            for item in subject:
                for key, value in item:
                    if key == 'commonName':
                        subject_cn = value
                        break
        
        if issuer:
            for item in issuer:
                for key, value in item:
                    if key == 'commonName':
                        issuer_cn = value
                        break
        
        # Obtener SANs (Subject Alternative Names)
        san_list = []
        for item in cert.get('subjectAltName', []):
            if item[0] == 'DNS':
                san_list.append(item[1])
        
        return {
            "subject": subject,
            "subject_cn": subject_cn,
            "issuer": issuer,
            "issuer_cn": issuer_cn,
            "not_before": not_before,
            "not_after": not_after,
            "days_to_expire": days_to_expire,
            "san_list": san_list,
            "serial_number": cert.get("serialNumber"),
            "version": cert.get("version")
        }
        
    except Exception as e:
        return {"error": str(e)}

def scan_tls(domains: List[str], delay: float) -> None:
    """Escanea certificados TLS de múltiples dominios"""
    total = len(domains)
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "TLS")
        
        cert_info = get_tls_cert_info(domain)
        lines = []
        
        if not cert_info or "error" in cert_info:
            error_msg = cert_info.get("error", "Error desconocido") if cert_info else "No se pudo conectar"
            lines.extend([
                "# Error obteniendo certificado TLS",
                f"Error: {error_msg}",
                "",
                "Posibles causas:",
                "- El dominio no tiene certificado TLS",
                "- El puerto 443 no está abierto", 
                "- Problemas de conectividad",
                "- Certificado inválido o expirado"
            ])
        else:
            # Información básica
            lines.extend([
                "# Información del certificado TLS",
                f"Subject CN: {cert_info.get('subject_cn', 'N/A')}",
                f"Issuer CN: {cert_info.get('issuer_cn', 'N/A')}",
                f"Válido desde: {cert_info.get('not_before', 'N/A')}",
                f"Válido hasta: {cert_info.get('not_after', 'N/A')}",
                ""
            ])
            
            # Días para expiración
            days = cert_info.get('days_to_expire')
            if days is not None:
                if days < 0:
                    lines.append(f"⚠️  CERTIFICADO EXPIRADO hace {abs(days)} días")
                elif days < 30:
                    lines.append(f"⚠️  CERTIFICADO EXPIRA EN {days} DÍAS")
                elif days < 90:
                    lines.append(f"⚠️  Certificado expira en {days} días")
                else:
                    lines.append(f"✅ Certificado expira en {days} días")
            
            lines.append("")
            
            # Subject Alternative Names
            san_list = cert_info.get('san_list', [])
            if san_list:
                lines.append("# Subject Alternative Names (SANs)")
                for san in san_list:
                    lines.append(f"- {san}")
                lines.append("")
            
            # Información adicional
            lines.extend([
                "# Detalles técnicos",
                f"Número de serie: {cert_info.get('serial_number', 'N/A')}",
                f"Versión: {cert_info.get('version', 'N/A')}"
            ])
        
        # Escribir al archivo unificado
        append_to_unified_output(domain, "TLS", lines)
        
        if i < total:
            time.sleep(delay)
    
    print()
