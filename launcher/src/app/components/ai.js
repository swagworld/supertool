import React, { useState, useEffect, useRef } from 'react';
import strings from '../../config/strings.json';

const AI = () => {
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [aiStatus, setAiStatus] = useState(null);
  const scrollRef = useRef(null);

  useEffect(() => {
    checkAI();
    window.electron.onAIAnalyzeFile((e, filePath) => {
      handleAnalyzeFile(filePath);
    });
  }, []);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages]);

  const checkAI = async () => {
    const status = await window.electron.checkAI();
    setAiStatus(status);
  };

  const handleAnalyzeFile = async (filePath) => {
    const userMsg = { role: 'user', content: `Analyze file: ${filePath}` };
    setMessages(prev => [...prev, userMsg]);
    setLoading(true);

    const result = await window.electron.queryAI(null, filePath);
    setLoading(false);

    if (result.success) {
      setMessages(prev => [...prev, { role: 'assistant', content: result.response }]);
    } else {
      setMessages(prev => [...prev, { role: 'system', content: result.error }]);
    }
  };

  const handleSend = async () => {
    if (!input.trim() || loading) return;

    const prompt = input.trim();
    setInput('');
    setMessages(prev => [...prev, { role: 'user', content: prompt }]);
    setLoading(true);

    const result = await window.electron.queryAI(prompt);
    setLoading(false);

    if (result.success) {
      setMessages(prev => [...prev, { role: 'assistant', content: result.response }]);
    } else {
      setMessages(prev => [...prev, { role: 'system', content: result.error }]);
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text);
  };

  return (
    <div>
      {aiStatus && !aiStatus.available && (
        <div className="ai-alert">
          <strong>AI not configured.</strong> Set your OpenCode API key in Settings (Ctrl+S).
        </div>
      )}

      <div className="app-scroller" ref={scrollRef}>
        <div className="ai-messages">
          {messages.length === 0 && (
            <div className="ai-message ai-message-system">
              <div className="ai-message-icon"><i className="icon-bulb"></i></div>
              <div className="ai-message-content">
                <pre>{strings.ai.welcome}</pre>
              </div>
            </div>
          )}

          {messages.map((msg, i) => (
            <div key={i} className={`ai-message ai-message-${msg.role}`}>
              <div className="ai-message-icon">
                <i className={msg.role === 'user' ? 'icon-user' : msg.role === 'assistant' ? 'icon-bulb' : 'icon-info'}></i>
              </div>
              <div className="ai-message-content">
                <pre>{msg.content}</pre>
                {msg.role === 'assistant' && (
                  <button className="ai-copy-btn" onClick={() => copyToClipboard(msg.content)}>
                    Copy
                  </button>
                )}
              </div>
            </div>
          ))}

          {loading && (
            <div className="ai-message ai-message-assistant">
              <div className="ai-message-icon"><i className="icon-bulb"></i></div>
              <div className="ai-message-content">
                <span className="ai-typing">{strings.ai.thinking}</span>
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="ai-input-container">
        <textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder="ask about RE, malware analysis, tools..."
          rows={1}
        />
        <button
          className="ai-send-btn"
          onClick={handleSend}
          disabled={loading || !input.trim()}
        >
          <i className="icon-arrow-right"></i>
        </button>
      </div>
    </div>
  );
};

export default AI;
