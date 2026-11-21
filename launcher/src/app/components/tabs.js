import React from 'react';
import sections from '../../config/sections.json';

const Tabs = ({ activeTab, setActiveTab }) => {
  return (
    <ul className="nav nav-tabs mb-3">
      {sections.sections.map((section) => (
        <li className="nav-item" key={section.slug}>
          <button
            className={`nav-link${activeTab === section.slug ? ' active' : ''}`}
            onClick={() => setActiveTab(section.slug)}
          >
            <i className={section.icon}></i>
            <span className="tab-title"> {section.name}</span>
          </button>
        </li>
      ))}
    </ul>
  );
};

export default Tabs;
