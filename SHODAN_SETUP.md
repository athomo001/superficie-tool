# Configuración de Shodan API

## ¿Qué es Shodan?

Shodan es un motor de búsqueda para dispositivos conectados a Internet. Permite encontrar:
- Servidores web
- Cámaras IP
- Dispositivos IoT
- Bases de datos expuestas
- Y mucho más

## ¿Necesito una API key?

**Para búsquedas manuales: NO**
- La herramienta genera queries que puedes copiar y pegar en shodan.io
- Ejemplo: `http.favicon.hash:123456789`

**Para búsquedas automáticas: SÍ**
- La herramienta puede hacer búsquedas automáticas por ti
- Necesitas registrarte en Shodan y obtener una API key

## Cómo obtener una API key de Shodan

1. **Registro gratuito:**
   - Ve a https://www.shodan.io
   - Crea una cuenta gratuita
   - Ve a https://account.shodan.io
   - Copia tu API key

2. **Límites de la cuenta gratuita:**
   - 100 búsquedas por mes
   - Acceso limitado a algunos filtros
   
3. **Cuentas de pago:**
   - Más búsquedas por mes
   - Acceso completo a la API
   - Datos históricos

## Cómo configurar la API key

### Opción 1: Archivo simple (recomendada)

**Crear archivo shodan_api.txt:**
```bash
echo "tu_api_key_aqui" > shodan_api.txt
```

### Opción 2: Configurador automático

```bash
python superficie.py --setup-shodan
```

## Ejemplos de uso con Shodan

### Modo interactivo con API
```bash
python superficie.py targets.txt
# Selecciona opción 7 para favicon + Shodan automático
# Selecciona opción 9 para configurar API key
```

### Modo batch con API
```bash
python superficie.py targets.txt --batch --modules shodan --shodan-api
```

### Solo favicon (sin API)
```bash
python superficie.py targets.txt --batch --modules favicon
```

## Qué información obtienes de Shodan

- **IPs que usan el mismo favicon**
- **Puertos abiertos en esas IPs**
- **Organización/ISP**
- **Ubicación geográfica**
- **Hostnames asociados**
- **Servicios expuestos**

## Ejemplo de resultado

```
📊 Resultados de Shodan: 5 de 127 total

[1] 192.168.1.1:80
    Organización: Example Corp
    Ubicación: San Francisco, United States
    Hostnames: example.com, www.example.com

[2] 10.0.0.1:443
    Organización: Another ISP
    Ubicación: London, United Kingdom
    Hostnames: another-site.com
```

## Casos de uso de seguridad

1. **Reconocimiento defensivo:**
   - Encuentra otros sitios de tu organización
   - Identifica assets expuestos no documentados

2. **Threat hunting:**
   - Busca infraestructura relacionada con atacantes
   - Identifica campañas de phishing

3. **Análisis de superficie de ataque:**
   - Mapea la huella digital de una organización
   - Encuentra configuraciones similares

## Problemas comunes

### "API key inválida"
- Verifica que copiaste la key completa
- Revisa que no tenga espacios al inicio/final

### "Límite de consultas excedido"
- Has superado tu límite mensual
- Espera al siguiente mes o actualiza tu plan

### "No se encontraron resultados"
- El favicon es único o muy poco común
- Intenta con otros dominios

## Seguridad y privacidad

- ⚠️  **No compartas tu API key públicamente**
- ⚠️  **No la subas a repositorios Git**
- ✅ **Usa variables de entorno en producción**
- ✅ **Revisa los logs para asegurar que no se impriman keys**

## Enlaces útiles

- [Shodan.io](https://www.shodan.io)
- [Documentación API](https://developer.shodan.io)
- [Precios](https://account.shodan.io/billing)
- [Filtros de búsqueda](https://www.shodan.io/search/filters)
