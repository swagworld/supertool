import React, { useState } from 'react';
import config from '../../config/app.json';

const Header = () => {
  const [spinning, setSpinning] = useState(false);

  const handleClick = () => {
    setSpinning(true);
    setTimeout(() => setSpinning(false), 1000);
  };

  return (
    <div className="heading-wrapper">
      <div className="image-wrapper" onClick={handleClick}>
        <svg
          width="48" height="48" viewBox="0 0 100 100"
          className={`logo-animatable${spinning ? ' spinning' : ''}`}
          style={{ cursor: 'pointer', transition: 'transform 1s ease' , transform: spinning ? 'rotate(360deg)' : 'none' }}
        >
          <circle cx="50" cy="50" r="45" fill="#0af" opacity="0.15" />
          <circle cx="50" cy="50" r="38" fill="none" stroke="#0af" strokeWidth="2" opacity="0.6" />
          <text x="50" y="62" textAnchor="middle" fill="#0af" fontSize="36" fontWeight="bold" fontFamily="monospace">S</text>
          <circle cx="50" cy="50" r="48" fill="none" stroke="#0af" strokeWidth="1" strokeDasharray="8 6" opacity="0.3">
            <animateTransform attributeName="transform" type="rotate" from="0 50 50" to="360 50 50" dur="20s" repeatCount="indefinite" />
          </circle>
        </svg>
      </div>
    </div>
  );
};

export default Header;
