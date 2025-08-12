# Requisitos del Sistema - Superficie Tool

## 📋 Dependencias Python
Estas se instalan automáticamente con `pip install -r requirements.txt`:

- **requests** (requerido) - Para conexiones HTTP/HTTPS
- **dnspython** (opcional) - Para consultas DNS avanzadas
- **mmh3** (opcional) - Para hashes de favicon
- **colorama** (opcional) - Para colores en terminal
- **shodan** (opcional) - Para API de Shodan

## 🖥️ Dependencias del Sistema

### WHOIS Command
El módulo de WHOIS requiere el comando `whois` del sistema:

#### Windows
```powershell
# Opción 1: Descargar desde Microsoft Sysinternals
# https://docs.microsoft.com/en-us/sysinternals/downloads/whois

# Opción 2: Con Chocolatey
choco install whois

# Opción 3: Con Windows Subsystem for Linux (WSL)
wsl sudo apt-get install whois

# Opción 4: Con Scoop
scoop install whois
```

#### Linux (Ubuntu/Debian)
```bash
sudo apt-get update
sudo apt-get install whois
```

#### macOS
```bash
# Con Homebrew
brew install whois

# Con MacPorts
sudo port install whois
```

#### Verificar Instalación
```bash
# Verificar que whois está disponible
whois --version

# Probar con un dominio
whois google.com
```

## ⚠️ Comportamiento sin WHOIS

Si el comando `whois` no está disponible:

1. **El programa continúa ejecutándose** - No se interrumpe
2. **Aviso claro** - Se muestra mensaje informativo con instrucciones
3. **Otros módulos funcionan** - Solo se omite el análisis WHOIS
4. **Reporte generado** - Se incluye información sobre la dependencia faltante

### Ejemplo de Mensaje
```
⚠️  WHOIS no está disponible en el sistema
   Opciones para instalar WHOIS:
   • Windows: Descargar desde https://docs.microsoft.com/en-us/sysinternals/downloads/whois
   • Windows con Chocolatey: choco install whois
   • Linux: sudo apt-get install whois
   • macOS: brew install whois
⏭️  Continuando sin análisis WHOIS...
```

## 🚀 Instalación Recomendada

### Para usuarios de Windows
```powershell
# 1. Instalar dependencias Python
pip install -r requirements.txt

# 2. Instalar WHOIS (elegir una opción)
choco install whois
# O descargar manualmente desde Microsoft Sysinternals

# 3. Verificar instalación
python superficie.py --help
```

### Para usuarios de Linux/macOS
```bash
# 1. Instalar WHOIS
sudo apt-get install whois  # Linux
brew install whois          # macOS

# 2. Instalar dependencias Python
pip install -r requirements.txt

# 3. Verificar instalación
python superficie.py --help
```

## 📊 Funcionalidad por Módulo

| Módulo | Dependencia Sistema | Alternativa sin Dependencia |
|--------|-------------------|----------------------------|
| DNS | Ninguna | ✅ Siempre funciona |
| ASN | Ninguna | ✅ Siempre funciona |
| HTTP | Ninguna | ✅ Siempre funciona |
| TLS | Ninguna | ✅ Siempre funciona |
| Headers | Ninguna | ✅ Siempre funciona |
| Puertos | Ninguna | ✅ Siempre funciona |
| **WHOIS** | **comando whois** | ⚠️ Requiere instalación |
| Subdominios | Ninguna | ✅ Siempre funciona |
| Tecnologías | Ninguna | ✅ Siempre funciona |
| Geolocalización | Ninguna | ✅ Siempre funciona |
| Favicon | Ninguna | ✅ Siempre funciona |
| Shodan | Ninguna (usa API) | ✅ Siempre funciona |

## 🔧 Solución de Problemas

### Error: "whois: command not found"
- **Causa**: El comando whois no está instalado
- **Solución**: Seguir instrucciones de instalación arriba
- **Alternativa**: Usar la herramienta sin el módulo WHOIS

### Error: "Access denied" en Windows
- **Causa**: Permisos insuficientes para instalar
- **Solución**: Ejecutar PowerShell como Administrador

### WHOIS funciona en terminal pero no en la herramienta
- **Causa**: PATH no actualizado
- **Solución**: Reiniciar terminal/VS Code después de la instalación

## 📝 Notas Importantes

1. **WHOIS es opcional** - La herramienta funciona sin él
2. **Otros módulos independientes** - No requieren dependencias del sistema  
3. **Detección automática** - La herramienta detecta si WHOIS está disponible
4. **Mensajes informativos** - Siempre se informa al usuario sobre dependencias faltantes
