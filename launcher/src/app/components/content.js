import React from 'react';
import Section from './section';
import AI from './ai';

const Content = ({ activeTab, missingSlugs, setActiveTab }) => {
  if (activeTab === 'ai') {
    return (
      <div className="tab-content" id="tab-content-ai">
        <AI />
      </div>
    );
  }

  return (
    <div className="tab-content">
      <Section
        activeTab={activeTab}
        missingSlugs={missingSlugs}
        setActiveTab={setActiveTab}
      />
    </div>
  );
};

export default Content;
