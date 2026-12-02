# ZambranoGD's Community List

## Cómo ejecutarlo en Visual Studio Code
1. Instala Node.js (v18 o superior): https://nodejs.org
2. Abre esta carpeta en VS Code (Archivo > Abrir carpeta).
3. En la terminal (Ctrl+ñ): `npm install` y luego `npm start`
4. Abre http://localhost:3000
5. **La primera cuenta que registres será administrador.**

## Configuración
- Enlace de Discord: `DISCORD` al inicio de `public/app.js`.
- Secreto de sesión: variable de entorno `SECRET` (obligatorio al publicar online).
- Datos: `data/db.json` (los 3 niveles de ejemplo se pueden borrar desde el panel Admin).

## Inicio de sesión con Discord
1. Ve a https://discord.com/developers/applications > **New Application**.
2. En **OAuth2** copia el *Client ID* y el *Client Secret* (Reset Secret si hace falta).
3. En **OAuth2 > Redirects** añade exactamente: `http://localhost:3000/auth/discord/callback`
   (al publicar online, añade también `https://TU-DOMINIO/auth/discord/callback`).
4. Arranca el servidor con las variables de entorno:
   - PowerShell: `$env:DISCORD_CLIENT_ID="..."; $env:DISCORD_CLIENT_SECRET="..."; npm start`
   - macOS/Linux: `DISCORD_CLIENT_ID=... DISCORD_CLIENT_SECRET=... npm start`
5. Online, define también `DISCORD_REDIRECT_URI` con la URL del paso 3.

Sin estas variables, el botón de Discord no aparece y el login normal sigue funcionando.
