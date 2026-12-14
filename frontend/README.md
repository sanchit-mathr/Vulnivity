# Vulnivity frontend

### Start the full application on Windows

After [setup](../docs/INSTALLATION.md), run this command from the `frontend` directory.

```powershell
..\start.ps1
```

Wait for `STARTUP-READY`. Open [Vulnivity](http://127.0.0.1:5173/) if needed. Keep the terminal open and press Ctrl+C to stop both services. Use `..\start.ps1 -NoBrowser` to open the page manually or `..\start.ps1 -Check` to verify startup with a disposable database and exit.

### Frontend-only development

Use `npm run dev` here only when the API is already running separately. Vite reads the application root `.env` and proxies `/api` to `APP_HOST` and `APP_PORT` (default `[::1]:8000`). Its default port is 5173. See the [full launch guide](../README.md#running-vulnivity) for manual startup and troubleshooting.

## React + TypeScript + Vite

This template provides a minimal setup to get React working in Vite with HMR and some ESLint rules.

Currently, two official plugins are available:

- [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react/README.md) uses [Babel](https://babeljs.io/) for Fast Refresh
- [@vitejs/plugin-react-swc](https://github.com/vitejs/vite-plugin-react-swc) uses [SWC](https://swc.rs/) for Fast Refresh

## Expanding the ESLint configuration

If you are developing a production application, we recommend updating the configuration to enable type aware lint rules:

- Configure the top-level `parserOptions` property like this:

```js
export default tseslint.config({
  languageOptions: {
    // other options...
    parserOptions: {
      project: ['./tsconfig.node.json', './tsconfig.app.json'],
      tsconfigRootDir: import.meta.dirname,
    },
  },
})
```

- Replace `tseslint.configs.recommended` to `tseslint.configs.recommendedTypeChecked` or `tseslint.configs.strictTypeChecked`
- Optionally add `...tseslint.configs.stylisticTypeChecked`
- Install [eslint-plugin-react](https://github.com/jsx-eslint/eslint-plugin-react) and update the config:

```js
// eslint.config.js
import react from 'eslint-plugin-react'

export default tseslint.config({
  // Set the react version
  settings: { react: { version: '18.3' } },
  plugins: {
    // Add the react plugin
    react,
  },
  rules: {
    // other rules...
    // Enable its recommended rules
    ...react.configs.recommended.rules,
    ...react.configs['jsx-runtime'].rules,
  },
})
```
