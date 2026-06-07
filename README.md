# Infiniti IA Vault

Sitio estatico para cifrar y descifrar documentos directamente en el navegador.

## Seguridad

- No usa backend ni API de OpenAI.
- No sube documentos a servidores.
- Usa Web Crypto API con `AES-GCM 256`.
- Deriva la clave desde el password con `PBKDF2 SHA-256` y `600,000` iteraciones.
- Cifra el contenido y los metadatos originales del documento.
- Si el password se pierde, el archivo no se puede recuperar desde este sitio.

## Uso

1. Abre el sitio en HTTPS, por ejemplo GitHub Pages o Vercel.
2. En `Cifrar documento`, selecciona el archivo y escribe un password fuerte.
3. Descarga el archivo `.infiniti`.
4. En `Descifrar documento`, selecciona el `.infiniti` y escribe el mismo password.

## Prueba local

```bash
node dev-server.js
```

Luego abre `http://127.0.0.1:4173/`.

## Publicacion gratis

GitHub Pages es suficiente porque todo es HTML, CSS y JavaScript estatico.

Vercel no es obligatorio. Puede usarse si se quiere un dominio, previews automaticos o despliegues mas comodos.

## GitHub Pages

En el repositorio:

1. Ve a `Settings`.
2. Abre `Pages`.
3. En `Build and deployment`, selecciona `Deploy from a branch`.
4. Elige la rama `main` y la carpeta `/root`.
5. Guarda los cambios.
