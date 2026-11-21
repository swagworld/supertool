import React, { useState, useEffect } from 'react';
import Head from './components/head';
import Header from './components/header';
import Tabs from './components/tabs';
import Content from './components/content';
import Footer from './components/footer';
import About from './components/about';
import Search from './components/search';
import Settings from './components/settings';

const Launcher = () => {
  const [activeTab, setActiveTab] = useState(() => {
    try { return localStorage.getItem('supertool-tab') || 'analyzing'; } catch(e) { return 'analyzing'; }
  });
  const [missingSlugs, setMissingSlugs] = useState([]);

  useEffect(() => {
    try { localStorage.setItem('supertool-tab', activeTab); } catch(e) {}
  }, [activeTab]);

  useEffect(() => {
    window.electron.onToolStatus((status) => {
      setMissingSlugs(status.missing || []);
    });

    window.electron.on('switch-to-ai', () => setActiveTab('ai'));
    window.electron.on('open-search', () => {
      document.dispatchEvent(new CustomEvent('open-search'));
    });
    window.electron.on('open-settings', () => {
      document.dispatchEvent(new CustomEvent('open-settings'));
    });
  }, []);

  return (
    <div className="container-fluid px-3 py-2">
      <Head />
      <Header />
      <Tabs activeTab={activeTab} setActiveTab={setActiveTab} />
      <div className="content-wrapper">
        <Content activeTab={activeTab} missingSlugs={missingSlugs} setActiveTab={setActiveTab} />
      </div>
      <Footer />
      <About />
      <Search setActiveTab={setActiveTab} />
      <Settings />
    </div>
  );
};

export default Launcher;
