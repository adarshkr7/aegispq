import { defineConfig } from 'vite';

// Relative base so the same build works on GitHub Pages, any static host, or a subfolder.
export default defineConfig({ base: './', build: { target: 'es2023', outDir: 'dist' } });
