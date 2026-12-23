import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import SafeIcon from '../../common/SafeIcon';

export function Icon({ name, ...props }) {
  return <SafeIcon name={name} {...props} />;
}

export function InfoTooltip({ text, label = 'Thông tin giải thích', className = '' }) {
  const cleanText = String(text || '').trim();
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [pinned, setPinned] = useState(false);
  const [pos, setPos] = useState(null);
  const tooltipId = useId();
  const triggerRef = useRef(null);
  const bubbleRef = useRef(null);

  const open = Boolean(cleanText && (hovered || focused || pinned));

  const updatePosition = useCallback(() => {
    if (typeof window === 'undefined' || !triggerRef.current || !bubbleRef.current) return;
    const rect = typeof triggerRef.current.getBoundingClientRect === 'function'
      ? triggerRef.current.getBoundingClientRect()
      : {top: 120, bottom: 138, left: 120, width: 17};
    const bRect = typeof bubbleRef.current.getBoundingClientRect === 'function'
      ? bubbleRef.current.getBoundingClientRect()
      : {width: 260, height: 64};
    const pad = 12;
    const gap = 8;
    const vw = window.innerWidth || 1280;
    const vh = window.innerHeight || 720;

    let top = rect.top - bRect.height - gap;
    let placement = 'top';
    if (top < pad) {
      top = rect.bottom + gap;
      placement = 'bottom';
    }
    if (top + bRect.height > vh - pad) {
      top = Math.max(pad, vh - bRect.height - pad);
    }

    let left = rect.left + (rect.width / 2) - (bRect.width / 2);
    left = Math.max(pad, Math.min(left, vw - bRect.width - pad));

    setPos({
      top: Math.round(top),
      left: Math.round(left),
      placement,
    });
  }, []);

  useEffect(() => {
    if (!open || typeof document === 'undefined' || typeof window === 'undefined') {
      setPos(null);
      return undefined;
    }
    updatePosition();
    const rafId = typeof window.requestAnimationFrame === 'function'
      ? window.requestAnimationFrame(updatePosition)
      : null;

    const handleDocPointer = (event) => {
      if (
        triggerRef.current?.contains(event.target)
        || bubbleRef.current?.contains(event.target)
      ) {
        return;
      }
      setPinned(false);
      setHovered(false);
      setFocused(false);
    };

    const handleKeyDown = (event) => {
      if (event.key === 'Escape') {
        setPinned(false);
        setHovered(false);
        setFocused(false);
        triggerRef.current?.blur?.();
      }
    };

    document.addEventListener('pointerdown', handleDocPointer, true);
    document.addEventListener('keydown', handleKeyDown);
    window.addEventListener('scroll', updatePosition, true);
    window.addEventListener('resize', updatePosition);
    return () => {
      if (rafId !== null && typeof window.cancelAnimationFrame === 'function') {
        window.cancelAnimationFrame(rafId);
      }
      document.removeEventListener('pointerdown', handleDocPointer, true);
      document.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('scroll', updatePosition, true);
      window.removeEventListener('resize', updatePosition);
    };
  }, [open, cleanText, updatePosition]);

  if (!cleanText) return null;

  return (
    <span
      className={`v2-info-tip${className ? ` ${className}` : ''}`}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
    >
      <button
        ref={triggerRef}
        type="button"
        className="v2-info-tip-btn"
        aria-label={label ? `Giải thích ${label}` : 'Thông tin giải thích'}
        aria-expanded={open}
        aria-describedby={open ? tooltipId : undefined}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        onKeyDown={(event) => {
          if (event.key === 'Tab') {
            setPinned(false);
            setHovered(false);
            setFocused(false);
          }
        }}
        onClick={(event) => {
          event.preventDefault();
          event.stopPropagation();
          if (pinned) {
            setPinned(false);
            setHovered(false);
            setFocused(false);
            event.currentTarget?.blur?.();
          } else {
            setPinned(true);
          }
        }}
      >
        <Icon name="Info" />
      </button>
      {open && typeof document !== 'undefined' && createPortal(
        <div
          ref={bubbleRef}
          id={tooltipId}
          role="tooltip"
          className={`v2-info-tip-bubble${pos?.placement ? ` is-${pos.placement}` : ''}`}
          style={{
            top: pos ? `${pos.top}px` : '-9999px',
            left: pos ? `${pos.left}px` : '-9999px',
            visibility: pos ? 'visible' : 'hidden',
          }}
        >
          {cleanText}
        </div>,
        document.body,
      )}
    </span>
  );
}

export function PageHeader({ eyebrow, title, description, actions }) {
  return (
    <div className="page-header">
      <div>
        {eyebrow && <div className="eyebrow">{eyebrow}</div>}
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  );
}

export function Card({ children, className = '', title, action }) {
  return (
    <section className={`card ${className}`}>
      {(title || action) && <div className="card-heading"><h3>{title}</h3>{action}</div>}
      {children}
    </section>
  );
}

export function Badge({ children, tone = 'neutral', className = '', ...props }) {
  return <span className={`badge badge-${tone}${className ? ` ${className}` : ''}`} {...props}>{children}</span>;
}

export function StatCard({ label, value, note, icon, tone = 'blue' }) {
  return (
    <div className="stat-card">
      <div className={`stat-icon tone-${tone}`}><Icon name={icon} /></div>
      <div className="stat-label">{label}</div>
      <strong>{value}</strong>
      <small>{note}</small>
    </div>
  );
}

export function EmptyState({ title, text, icon = 'Inbox' }) {
  return <div className="empty-state"><Icon name={icon} /><strong>{title}</strong><p>{text}</p></div>;
}

export function DataNotice({ children }) {
  return <div className="notice"><Icon name="Info" /><span>{children}</span></div>;
}

export function BarRow({ label, value, max, color = 'blue', suffix = '' }) {
  const width = max ? Math.min((value / max) * 100, 100) : 0;
  return (
    <div className="bar-row">
      <div className="bar-meta"><span>{label}</span><strong>{value}{suffix}</strong></div>
      <div className="bar-track"><div className={`bar-fill ${color}`} style={{ width: `${width}%` }} /></div>
    </div>
  );
}

export function SectionTitle({ title, text }) {
  return <div className="section-title"><h2>{title}</h2>{text && <p>{text}</p>}</div>;
}