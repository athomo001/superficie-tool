# Superficie Tool - Documentación Completa

## 📋 Índice

- [Descripción General](#descripción-general)
- [Características](#características)
- [Instalación](#instalación)
- [Guía de Uso](#guía-de-uso)
- [Módulos de Escaneo](#módulos-de-escaneo)
- [Configuración Avanzada](#configuración-avanzada)
- [Ejemplos Prácticos](#ejemplos-prácticos)
- [Arquitectura del Software](#arquitectura-del-software)
- [Solución de Problemas](#solución-de-problemas)
- [Contribuciones](#contribuciones)

---

## 📖 Descripción General

**Superficie Tool** es una herramienta de reconocimiento de superficie de ataque diseñada para profesionales de ciberseguridad, administradores de sistemas y analistas de seguridad. Permite recopilar información de dominios y URLs de manera automatizada y organizada.

### 🎯 Propósito

- **Reconocimiento defensivo**: Mapear la superficie de ataque de tu organización
- **Análisis de seguridad**: Evaluar configuraciones y exposición de servicios
- **Threat hunting**: Buscar indicadores de compromiso
- **Auditorías de seguridad**: Documentar assets y configuraciones

### ✨ Características Principales

- ✅ **Modular**: Arquitectura separada en módulos especializados
- ✅ **Automático**: Gestión de dependencias sin intervención manual
- ✅ **Flexible**: Modo interactivo y modo batch
- ✅ **Robusto**: Manejo inteligente de errores y timeouts
- ✅ **Extensible**: Fácil agregar nuevos módulos
- ✅ **Profesional**: Salida organizada y logs detallados

---

## 🚀 Características

### 🔍 Módulos de Escaneo

| Módulo | Función | Información Obtenida |
|--------|---------|---------------------|
| **DNS** | Resolución de registros DNS | A, AAAA, CNAME, NS, MX, TXT |
| **ASN** | Información de sistemas autónomos | ASN, prefijos BGP, organización |
| **HTTP** | Análisis de servicios web | Redirecciones, headers, códigos de respuesta |
| **TLS** | Certificados SSL/TLS | Emisor, validez, SANs, días para expirar |
| **Headers** | Headers de seguridad | HSTS, CSP, X-Frame-Options, etc. |
| **Favicon** | Hash de favicons | Hash mmh3 para búsquedas en Shodan |
| **Shodan** | Búsquedas automáticas | IPs relacionadas, puertos, geolocalización |

### 🎨 Interfaz de Usuario

- **Modo Interactivo**: Menú amigable con opciones numeradas
- **Modo Batch**: Ejecución automática para CI/CD
- **Progreso Visual**: Barras de progreso con colores
- **Ayuda Contextual**: Mensajes informativos y de error claros

### 🔧 Gestión de Dependencias

- **Instalación Automática**: Detecta e instala dependencias faltantes
- **Dependencias Opcionales**: Funciona sin todas las librerías
- **Manejo Gracioso**: Continúa funcionando con funcionalidad reducida

---

## 📦 Instalación

### Requisitos del Sistema

- **Python**: 3.7 o superior
- **Sistema Operativo**: Windows, Linux, macOS
- **Conexión a Internet**: Para instalación de dependencias y escaneos

### Instalación Rápida

```bash
# 1. Clonar o descargar el proyecto
git clone <repositorio>
cd superficie_tool

# 2. Ejecutar con instalación automática
python superficie.py targets.txt --install-deps
```

### Instalación Manual

```bash
# Dependencias básicas (requeridas)
pip install requests

# Dependencias opcionales (recomendadas)
pip install dnspython mmh3 colorama shodan

# O usar requirements.txt
pip install -r requirements.txt
```

### Verificación de Instalación

```bash
# Ver ayuda
python superficie.py --help

# Ver versión
python superficie.py --version
```

---

## 📚 Guía de Uso

### 1. Preparación del Archivo de Targets

Crea un archivo `targets.txt` con los dominios a escanear:

```
# Comentarios empiezan con #
google.com
github.com
https://stackoverflow.com
example.org
```

**Formatos soportados:**
- Dominios simples: `example.com`
- URLs completas: `https://example.com`
- Dominios internacionales: `xañ.example.com`

### 2. Modo Interactivo (Recomendado)

```bash
python superficie.py targets.txt
```

**Menú disponible:**
```
[1] DNS básico
[2] ASN y prefijo  
[3] HTTP: redirecciones + headers
[4] TLS: certificados
[5] Headers de seguridad
[6] Favicon hash
[7] Favicon + Shodan automático
[8] Ejecutar TODO
[9] Configurar Shodan
[0] Salir
```

### 3. Modo Batch (Automatización)

```bash
# Escaneo completo
python superficie.py targets.txt --batch --modules all

# Módulos específicos
python superficie.py targets.txt --batch --modules dns http tls

# Con delay personalizado
python superficie.py targets.txt --batch --delay 2.0

# Con Shodan automático
python superficie.py targets.txt --batch --modules shodan --shodan-api
```

### 4. Opciones Avanzadas

```bash
# Directorio de salida personalizado
python superficie.py targets.txt --output resultados

# Solo configurar Shodan
python superficie.py --setup-shodan

# Instalar dependencias sin ejecutar
python superficie.py targets.txt --install-deps --batch --modules dns
```

---

## 🔍 Módulos de Escaneo

### 1. DNS Scanner

**Propósito**: Resolución de registros DNS básicos y avanzados.

**Dependencias**: 
- `dnspython` (opcional, mejora funcionalidad)
- Fallback a `socket` nativo de Python

**Información recopilada**:
- **A**: Direcciones IPv4
- **AAAA**: Direcciones IPv6  
- **CNAME**: Alias canónicos
- **NS**: Servidores de nombres
- **MX**: Servidores de correo
- **TXT**: Registros de texto (SPF, DKIM, etc.)

**Ejemplo de salida**:
```
## A
192.168.1.1
10.0.0.1

## MX
10 mail.example.com
20 backup-mail.example.com

## TXT
v=spf1 include:_spf.google.com ~all
```

### 2. ASN Scanner

**Propósito**: Información de sistemas autónomos y prefijos BGP.

**Fuente**: Team Cymru whois service

**Información recopilada**:
- Número ASN
- Nombre de la organización
- Prefijo BGP
- País de registro
- Fecha de asignación

**Ejemplo de salida**:
```
example.com | 192.168.1.1 | ASN 15169 | Google LLC | 192.168.1.0/24 | US/ARIN | 2000-03-30
```

### 3. HTTP Scanner

**Propósito**: Análisis de servicios web HTTP/HTTPS.

**Funcionalidades**:
- Seguimiento de redirecciones
- Captura de headers finales
- Detección de códigos de respuesta
- Análisis de cadenas de redirección

**Ejemplo de salida**:
```
# Chain
301 -> https://example.com/
200 -> https://www.example.com/

# Headers (final)
Server: nginx/1.18.0
Content-Type: text/html; charset=UTF-8
```

### 4. TLS Scanner

**Propósito**: Análisis de certificados SSL/TLS.

**Información recopilada**:
- Subject y emisor del certificado
- Fechas de validez
- Días hasta expiración
- Subject Alternative Names (SANs)
- Número de serie

**Ejemplo de salida**:
```
Subject CN: example.com
Issuer CN: Let's Encrypt Authority X3
Válido desde: Jan 15 00:00:00 2024 GMT
Válido hasta: Apr 15 23:59:59 2024 GMT
✅ Certificado expira en 89 días

# Subject Alternative Names (SANs)
- example.com
- www.example.com
```

### 5. Security Headers Scanner

**Propósito**: Verificación de headers de seguridad HTTP.

**Headers analizados**:
- `Strict-Transport-Security` (HSTS)
- `Content-Security-Policy` (CSP)
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`
- `Server`
- `X-Powered-By`

**Ejemplo de salida**:
```
strict-transport-security: max-age=31536000; includeSubDomains
content-security-policy: default-src 'self'
x-frame-options: DENY
x-content-type-options: nosniff

# Análisis básico
Headers de seguridad presentes: 6/8
✅ Buena configuración de seguridad
```

### 6. Favicon Scanner

**Propósito**: Generación de hashes mmh3 de favicons para búsquedas en Shodan.

**Dependencias**: `mmh3`, `requests`

**Información recopilada**:
- Hash mmh3 del favicon
- Query para Shodan
- Instrucciones de uso

**Ejemplo de salida**:
```
✅ Hash mmh3: -1588080585

# Query para Shodan (búsqueda manual)
http.favicon.hash:-1588080585

# Uso manual en Shodan:
1. Ve a https://www.shodan.io
2. Pega la query de arriba en el buscador
3. Encontrarás otros sitios con el mismo favicon
```

### 7. Shodan Scanner

**Propósito**: Búsquedas automáticas en Shodan usando el hash del favicon.

**Requisitos**: API key de Shodan (gratuita)

**Información adicional**:
- IPs que usan el mismo favicon
- Puertos abiertos
- Organización/ISP
- Geolocalización
- Hostnames asociados

**Ejemplo de salida**:
```
📊 Resultados de Shodan: 3 de 127 total

[1] 203.0.113.1:80
    Organización: Example Hosting Corp
    Ubicación: San Francisco, United States
    Hostnames: cdn.example.com, assets.example.com

[2] 198.51.100.5:443
    Organización: Another ISP Ltd
    Ubicación: London, United Kingdom
    Hostnames: mirror.example.org
```

---

## ⚙️ Configuración Avanzada

### Configuración de Shodan

**Método 1: Archivo simple**
```bash
echo "tu_api_key_aqui" > shodan_api.txt
```

**Método 2: Configurador automático**
```bash
python superficie.py --setup-shodan
```

**Obtener API key gratuita**:
1. Registrarse en https://www.shodan.io
2. Ir a https://account.shodan.io
3. Copiar la API key
4. Usar uno de los métodos arriba

### Configuración de Timeouts

Editar `config.py`:
```python
# Timeouts personalizados
DNS_TIMEOUT = 6.0      # DNS queries
HTTP_TIMEOUT = 15.0    # HTTP requests  
TLS_TIMEOUT = 8.0      # TLS handshake
```

### Configuración de Delays

```bash
# Delay entre dominios (segundos)
python superficie.py targets.txt --delay 2.5

# Sin delay (máxima velocidad)
python superficie.py targets.txt --delay 0
```

### Headers HTTP Personalizados

Editar `core/http_scanner.py`:
```python
headers = {
    'User-Agent': 'MiHerramienta/1.0',
    'Accept': 'text/html,application/xhtml+xml'
}
```

---

## 💡 Ejemplos Prácticos

### Caso 1: Auditoría de Dominio Corporativo

```bash
# Crear lista de dominios
echo "empresa.com" > auditoria.txt
echo "www.empresa.com" >> auditoria.txt
echo "mail.empresa.com" >> auditoria.txt
echo "ftp.empresa.com" >> auditoria.txt

# Escaneo completo
python superficie.py auditoria.txt --batch --modules all --output auditoria_resultados
```

### Caso 2: Verificación de Headers de Seguridad

```bash
# Solo headers de seguridad
python superficie.py targets.txt --batch --modules headers

# Revisar resultados
cat salida/headers/*.txt | grep -E "(strict-transport|content-security)"
```

### Caso 3: Monitoreo de Certificados

```bash
# Solo certificados TLS
python superficie.py targets.txt --batch --modules tls

# Buscar certificados próximos a expirar
grep -r "expira en" salida/tls/ | grep -E "([0-9]|[12][0-9]|30) días"
```

### Caso 4: Threat Hunting con Shodan

```bash
# Configurar Shodan
echo "tu_api_key" > shodan_api.txt

# Buscar infraestructura relacionada
python superficie.py sospechosos.txt --batch --modules shodan --shodan-api
```

### Caso 5: CI/CD Integration

```bash
#!/bin/bash
# Script para Jenkins/GitHub Actions

# Ejecutar escaneo
python superficie.py assets.txt --batch --modules all --output scan_$(date +%Y%m%d)

# Verificar certificados próximos a expirar
if grep -r "expira en [0-9] días" scan_*/tls/; then
    echo "⚠️ ALERTA: Certificados próximos a expirar"
    exit 1
fi

echo "✅ Escaneo completado sin alertas"
```

---

## 🏗️ Arquitectura del Software

### Estructura de Directorios

```
superficie_tool/
├── superficie.py          # Punto de entrada principal
├── config.py             # Configuración centralizada
├── requirements.txt      # Dependencias del proyecto
├── targets.txt           # Ejemplo de archivo de targets
├── shodan_api.txt.example # Ejemplo configuración Shodan
├── README.md             # Documentación básica
├── DOCS.md              # Esta documentación
├── SHODAN_SETUP.md      # Guía específica de Shodan
├── .gitignore           # Archivos excluidos de Git
├── .vscode/             # Configuración VS Code
│   ├── settings.json
│   └── tasks.json
├── core/                # Módulos principales
│   ├── __init__.py
│   ├── dns_scanner.py
│   ├── asn_scanner.py
│   ├── http_scanner.py
│   ├── tls_scanner.py
│   ├── favicon_scanner.py
│   └── shodan_scanner.py
└── utils/               # Utilidades compartidas
    ├── __init__.py
    ├── dependencies.py  # Gestión de dependencias
    └── common.py        # Funciones comunes
```

### Flujo de Ejecución

```mermaid
graph TD
    A[Inicio] --> B[Parsear argumentos]
    B --> C[Verificar dependencias]
    C --> D[Cargar targets]
    D --> E[Validar dominios]
    E --> F{Modo batch?}
    F -->|Sí| G[Ejecutar módulos batch]
    F -->|No| H[Mostrar menú interactivo]
    H --> I[Seleccionar opción]
    I --> J[Ejecutar módulo seleccionado]
    J --> H
    G --> K[Guardar resultados]
    J --> K
    K --> L[Fin]
```

### Patrón de Diseño

**Arquitectura modular**:
- Cada módulo es independiente
- Interfaz consistente entre módulos
- Fácil agregar nuevos módulos
- Configuración centralizada

**Principios aplicados**:
- **Single Responsibility**: Cada módulo tiene una función específica
- **Open/Closed**: Abierto para extensión, cerrado para modificación
- **Dependency Injection**: Gestión centralizada de dependencias

### API Interna

**Interfaz estándar de módulos**:
```python
def scan_modulo(domains: List[str], delay: float) -> None:
    """
    Interfaz estándar para módulos de escaneo
    
    Args:
        domains: Lista de dominios a escanear
        delay: Tiempo de espera entre dominios
    """
    pass
```

**Funciones utilitarias**:
```python
# Gestión de archivos
write_lines(path: str, lines: List[str])
ensure_dir(path: str)

# Validación
validate_domain(domain: str) -> bool
to_domain_and_url(input: str) -> Tuple[str, str]

# UI
print_progress(current: int, total: int, domain: str, action: str)
print_status(message: str, status: str)
```

---

## 🛠️ Solución de Problemas

### Errores Comunes

#### "Import could not be resolved"
**Causa**: Dependencias no instaladas
**Solución**:
```bash
python superficie.py targets.txt --install-deps
```

#### "Archivo no encontrado: targets.txt"
**Causa**: Archivo de targets no existe
**Solución**:
```bash
# Crear archivo de targets
echo "example.com" > targets.txt
```

#### "No module named 'requests'"
**Causa**: Dependencia crítica faltante
**Solución**:
```bash
pip install requests
```

#### "API key inválida" (Shodan)
**Causa**: API key incorrecta o expirada
**Solución**:
1. Verificar API key en https://account.shodan.io
2. Recrear archivo `shodan_api.txt`
3. Ejecutar `python superficie.py --setup-shodan`

#### "Límite de consultas excedido" (Shodan)
**Causa**: Límite mensual de API alcanzado
**Solución**:
- Esperar al siguiente mes
- Actualizar plan en Shodan
- Usar modo manual (sin API)

### Problemas de Red

#### Timeouts frecuentes
**Solución**: Aumentar delays
```bash
python superficie.py targets.txt --delay 3.0
```

#### Certificados SSL inválidos
**Comportamiento**: Se reporta pero no detiene ejecución
**Normal**: Algunos sitios tienen configuraciones problemáticas

#### DNS no resuelve
**Causa**: Problemas de conectividad o DNS
**Solución**: Verificar conexión a internet

### Problemas de Rendimiento

#### Ejecución lenta
**Optimizaciones**:
```bash
# Reducir delay
python superficie.py targets.txt --delay 0.5

# Ejecutar módulos específicos
python superficie.py targets.txt --batch --modules dns http

# Dividir lista de targets
split -l 50 targets.txt targets_part_
```

#### Memoria alta
**Causa**: Listas muy grandes de dominios
**Solución**: Procesar en lotes más pequeños

### Problemas de Permisos

#### No puede crear directorios
**Solución**: Ejecutar con permisos adecuados o cambiar directorio de salida
```bash
python superficie.py targets.txt --output ~/resultados
```

### Debug Mode

**Habilitar logging detallado** (editar `config.py`):
```python
import logging
logging.basicConfig(level=logging.DEBUG)
```

---

## 🤝 Contribuciones

### Cómo Contribuir

1. **Fork** del proyecto
2. **Crear rama** para tu feature: `git checkout -b feature/nueva-funcionalidad`
3. **Commit** cambios: `git commit -am 'Agrega nueva funcionalidad'`
4. **Push** a la rama: `git push origin feature/nueva-funcionalidad`
5. **Crear Pull Request**

### Agregar Nuevo Módulo

**1. Crear archivo de módulo**:
```python
# core/nuevo_scanner.py
def scan_nuevo(domains: List[str], delay: float) -> None:
    """Nuevo módulo de escaneo"""
    outdir = Config.get_output_dir("nuevo")
    
    for i, domain in enumerate(domains, 1):
        print_progress(i, len(domains), domain, "NUEVO")
        
        # Tu lógica aquí
        lines = ["# Resultados del nuevo módulo"]
        
        write_lines(f"{outdir}/{domain}.txt", lines)
        time.sleep(delay)
    
    print()
```

**2. Agregar al menú** (`superficie.py`):
```python
# En show_menu()
[X] Nuevo módulo

# En run_interactive_mode()
elif option == "X":
    scan_nuevo(domains, delay)

# En module_map
'nuevo': ('Nuevo Módulo', scan_nuevo)
```

### Estándares de Código

- **Documentación**: Docstrings en español
- **Tipo hints**: Usar typing para argumentos y retornos
- **Manejo de errores**: Try/except con logging apropiado
- **Nombres**: Variables y funciones en español
- **Formato**: Seguir estilo existente

### Testing

**Ejecutar tests básicos**:
```bash
# Test con dominio conocido
echo "google.com" > test.txt
python superficie.py test.txt --batch --modules dns

# Verificar salida
ls salida/dns/google.com.txt
```

---

## 📄 Licencia

Este proyecto está bajo licencia MIT. Ver archivo `LICENSE` para detalles.

---

## 📞 Soporte

- **Issues**: Reportar problemas en el repositorio
- **Documentación**: Este archivo y README.md
- **Ejemplos**: Directorio `examples/` (si existe)

---

## 🔄 Historial de Versiones

### v2.0 (Actual)
- ✅ Arquitectura modular
- ✅ Gestión automática de dependencias  
- ✅ Integración con Shodan
- ✅ Modo batch y modo interactivo
- ✅ Mejor manejo de errores

### v1.0 (Original)
- ✅ Funcionalidad básica
- ✅ Escaneo DNS, ASN, HTTP, TLS
- ✅ Headers de seguridad
- ✅ Hash de favicon

---

**Desarrollado con ❤️ para la comunidad de ciberseguridad**
