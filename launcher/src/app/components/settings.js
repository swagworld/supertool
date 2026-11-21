import React, { useState, useEffect } from 'react';
import {
  MDBModal as Modal,
  MDBModalDialog as Dialog,
  MDBModalContent as Content,
  MDBModalHeader as Header,
  MDBModalBody as Body,
  MDBModalFooter as Footer,
  MDBBtn as Btn,
  MDBSwitch as Switch,
  MDBInput as Input
} from 'mdb-react-ui-kit';

const Settings = () => {
  const [isOpen, setIsOpen] = useState(false);
  const [settings, setSettings] = useState({
    minimizeToTray: false,
    aiApiKey: '',
    baseDir: ''
  });

  useEffect(() => {
    const handler = () => {
      if (window.__activeModal) return;
      window.__activeModal = true;
      loadCurrentSettings();
      setIsOpen(true);
    };
    document.addEventListener('open-settings', handler);
    return () => document.removeEventListener('open-settings', handler);
  }, []);

  const loadCurrentSettings = async () => {
    const current = await window.electron.getSettings();
    setSettings(prev => ({ ...prev, ...current }));
  };

  const close = () => {
    window.__activeModal = false;
    setIsOpen(false);
  };

  const save = async () => {
    await window.electron.saveSettings(settings);
    close();
  };

  return (
    <Modal open={isOpen} setOpen={setIsOpen} className="settings-modal" tabIndex="-1" staticBackdrop>
      <Dialog centered>
        <Content>
          <Header>
            <h5 className="modal-title">Settings</h5>
          </Header>
          <Body>
            <div className="settings-scroll-area">
              <div className="settings-subtitle">General</div>
              <div className="mb-3">
                <Switch
                  label="Minimize to tray on close"
                  checked={settings.minimizeToTray}
                  onChange={(e) => setSettings(prev => ({ ...prev, minimizeToTray: e.target.checked }))}
                />
              </div>

              <div className="settings-subtitle">AI Configuration</div>
              <div className="mb-3">
                <Input
                  label="OpenCode API Key"
                  type="password"
                  value={settings.aiApiKey || ''}
                  onChange={(e) => setSettings(prev => ({ ...prev, aiApiKey: e.target.value }))}
                />
              </div>

              <div className="settings-subtitle">Paths</div>
              <div className="mb-3">
                <Input
                  label="Tools Base Directory (leave empty for auto)"
                  value={settings.baseDir || ''}
                  onChange={(e) => setSettings(prev => ({ ...prev, baseDir: e.target.value }))}
                />
              </div>
            </div>
          </Body>
          <Footer>
            <Btn color="secondary" onClick={close}>Cancel</Btn>
            <Btn color="primary" onClick={save}>Save</Btn>
          </Footer>
        </Content>
      </Dialog>
    </Modal>
  );
};

export default Settings;
