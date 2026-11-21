import React, { useState, useEffect, useRef } from 'react';
import {
  MDBModal as Modal,
  MDBModalDialog as Dialog,
  MDBModalContent as Content,
  MDBModalBody as Body,
  MDBModalFooter as Footer,
  MDBBtn as Btn,
  MDBInput as Input
} from 'mdb-react-ui-kit';
import items from '../../config/items.json';

const Search = ({ setActiveTab }) => {
  const [isOpen, setIsOpen] = useState(false);
  const [query, setQuery] = useState('');
  const inputRef = useRef(null);

  useEffect(() => {
    const handler = () => {
      if (window.__activeModal) return;
      window.__activeModal = true;
      setIsOpen(true);
      setQuery('');
    };
    document.addEventListener('open-search', handler);
    return () => document.removeEventListener('open-search', handler);
  }, []);

  useEffect(() => {
    if (isOpen && inputRef.current) {
      setTimeout(() => inputRef.current?.focus(), 200);
    }
  }, [isOpen]);

  const close = () => {
    window.__activeModal = false;
    setIsOpen(false);
  };

  const results = query.length >= 2
    ? items.items.filter(i =>
        i.name.toLowerCase().includes(query.toLowerCase()) ||
        i.desc.toLowerCase().includes(query.toLowerCase())
      ).slice(0, 20)
    : [];

  const handleSelect = (item) => {
    setActiveTab(item.section);
    close();
    window.electron.click(item);
  };

  return (
    <Modal open={isOpen} setOpen={setIsOpen} className="search-modal" tabIndex="-1" staticBackdrop>
      <Dialog centered>
        <Content>
          <Body>
            <Input
              label="Search tools..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              inputRef={inputRef}
            />
            <div className="search-results">
              {results.map((item) => (
                <div
                  key={item.slug}
                  className="search-result-item"
                  onClick={() => handleSelect(item)}
                >
                  <strong>{item.name}</strong>
                  <br />
                  <small style={{ color: '#888' }}>{item.desc}</small>
                </div>
              ))}
              {query.length >= 2 && results.length === 0 && (
                <p style={{ textAlign: 'center', color: '#666', padding: '20px' }}>
                  no tools found
                </p>
              )}
            </div>
          </Body>
          <Footer>
            <Btn color="primary" onClick={close}>Close</Btn>
          </Footer>
        </Content>
      </Dialog>
    </Modal>
  );
};

export default Search;
