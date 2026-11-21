import React, { useState, useEffect } from 'react';
import sections from '../../config/sections.json';
import items from '../../config/items.json';

const typeIcons = {
  exe: 'icon-control-play',
  cli: 'icon-screen-desktop',
  zip: 'icon-folder',
  folder: 'icon-folder',
  script: 'icon-note',
  doc: 'icon-notebook',
  xm: 'icon-music-tone'
};

const ItemButton = ({ item, disabled, onContext }) => {
  const icon = typeIcons[item.type] || 'icon-control-play';

  const handleClick = () => {
    if (disabled) return;
    window.electron.click(item);
  };

  const handleContext = (e) => {
    e.preventDefault();
    onContext(e, item);
  };

  return (
    <button
      className={`btn type-${item.type}`}
      disabled={disabled}
      onClick={handleClick}
      onContextMenu={handleContext}
      title={item.desc}
    >
      <i className={icon}></i> {item.name}
    </button>
  );
};

const ContextMenu = ({ x, y, item, onClose }) => {
  useEffect(() => {
    const close = () => onClose();
    document.addEventListener('click', close);
    return () => document.removeEventListener('click', close);
  }, [onClose]);

  return (
    <div className="context-menu" style={{ left: x, top: y }}>
      <div className="context-menu-header">{item.name}</div>
      <div className="context-menu-item" onClick={() => { window.electron.exploreItem(item); onClose(); }}>
        <i className="icon-folder-alt"></i> Explore
      </div>
      {item.url && (
        <div className="context-menu-item" onClick={() => { window.electron.openUrl(item.url); onClose(); }}>
          <i className="icon-globe"></i> Homepage
        </div>
      )}
    </div>
  );
};

const Section = ({ activeTab, missingSlugs, setActiveTab }) => {
  const [contextMenu, setContextMenu] = useState(null);

  const section = sections.sections.find(s => s.slug === activeTab);
  if (!section) return <p>Section not found.</p>;

  const sectionItems = items.items.filter(i => i.section === activeTab);
  const missingSet = new Set(missingSlugs);

  const subs = section.sub || [];

  return (
    <div className="app-scroller">
      <div className="section-container">
        {subs.length > 0 ? subs.map(sub => {
          const subItems = sectionItems.filter(i => i.sub === sub.slug && !i.extra);
          const extraItems = sectionItems.filter(i => i.sub === sub.slug && i.extra);
          if (subItems.length === 0 && extraItems.length === 0) return null;

          return (
            <div className="section-wrapper" key={sub.slug}>
              <h3 className="section-title">{sub.name}</h3>
              <div className="button-wrapper">
                {subItems.map(item => (
                  <ItemButton
                    key={item.slug}
                    item={item}
                    disabled={missingSet.has(item.slug)}
                    onContext={(e, it) => setContextMenu({ x: e.clientX, y: e.clientY, item: it })}
                  />
                ))}
              </div>
              {extraItems.length > 0 && (
                <div className="extra-wrapper">
                  <div className="button-wrapper">
                    {extraItems.map(item => (
                      <ItemButton
                        key={item.slug}
                        item={item}
                        disabled={missingSet.has(item.slug)}
                        onContext={(e, it) => setContextMenu({ x: e.clientX, y: e.clientY, item: it })}
                      />
                    ))}
                  </div>
                </div>
              )}
            </div>
          );
        }) : (
          <div className="button-wrapper">
            {sectionItems.map(item => (
              <ItemButton
                key={item.slug}
                item={item}
                disabled={missingSet.has(item.slug)}
                onContext={(e, it) => setContextMenu({ x: e.clientX, y: e.clientY, item: it })}
              />
            ))}
          </div>
        )}
      </div>

      {contextMenu && (
        <ContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          item={contextMenu.item}
          onClose={() => setContextMenu(null)}
        />
      )}
    </div>
  );
};

export default Section;
