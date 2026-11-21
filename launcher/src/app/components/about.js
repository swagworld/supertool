import React, { useState, useEffect } from 'react';
import {
  MDBModal as Modal,
  MDBModalDialog as Dialog,
  MDBModalContent as Content,
  MDBModalBody as Body,
  MDBModalFooter as Footer,
  MDBBtn as Btn,
  MDBContainer as Container,
  MDBRow as Row,
  MDBCol as Col
} from 'mdb-react-ui-kit';
import config from '../../config/app.json';

const About = () => {
  const [isOpen, setIsOpen] = useState(false);

  const open = () => {
    if (window.__activeModal) return;
    window.__activeModal = true;
    setIsOpen(true);
  };

  const close = () => {
    window.__activeModal = false;
    setIsOpen(false);
  };

  useEffect(() => {
    window.electron.on('open-about', open);
    return () => window.electron.off('open-about', open);
  }, []);

  return (
    <Modal open={isOpen} setOpen={setIsOpen} className="about-modal" tabIndex="-1" staticBackdrop>
      <Dialog centered>
        <Content>
          <Body>
            <Container className="d-flex align-items-center justify-content-center text-center">
              <Row>
                <Col>
                  <h1>{config.name}</h1>
                  <p><strong>Version</strong> {config.version} (x64)</p>
                  <p className="mb-2">{config.about.desc}</p>
                  <hr />
                  <p>
                    <strong>Built by</strong> {config.author.name}
                    <span className="space"> </span>
                    (<a href={config.author.url} className="page-link">{config.author.nickname}</a>)
                  </p>
                  <p>
                    <a href="https://discord.gg/ojailbreaks" className="page-link">
                      <i className="icon-social-github"></i> Discord
                    </a>
                  </p>
                </Col>
              </Row>
            </Container>
          </Body>
          <Footer>
            <Btn color="primary" onClick={close}>Close</Btn>
          </Footer>
        </Content>
      </Dialog>
    </Modal>
  );
};

export default About;
