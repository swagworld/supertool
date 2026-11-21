import React from 'react';
import { createRoot } from 'react-dom/client';
import Launcher from './app/launcher';

const root = createRoot(document.getElementById('root'));
root.render(<Launcher />);
