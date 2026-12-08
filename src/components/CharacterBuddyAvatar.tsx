import React from 'react';
import { BuddyVisualState } from '../types';

interface CharacterBuddyAvatarProps {
  state: BuddyVisualState;
  size?: 'sm' | 'md' | 'lg';
}

const STATE_PALETTE: Record<
  BuddyVisualState,
  {
    ring: string;
    bg: string;
    accent: string;
    visor: string;
    eye: string;
  }
> = {
  ready: {
    ring: '#3b82f6',
    bg: '#101827',
    accent: '#6366f1',
    visor: '#93c5fd',
    eye: '#e2e8f0',
  },
  analyzing: {
    ring: '#38bdf8',
    bg: '#0c1a2a',
    accent: '#0ea5e9',
    visor: '#7dd3fc',
    eye: '#bae6fd',
  },
  path_highlighted: {
    ring: '#a78bfa',
    bg: '#16132b',
    accent: '#8b5cf6',
    visor: '#c4b5fd',
    eye: '#ede9fe',
  },
  proof_verified: {
    ring: '#10b981',
    bg: '#0d1f1a',
    accent: '#34d399',
    visor: '#6ee7b7',
    eye: '#d1fae5',
  },
  viewer_restricted: {
    ring: '#f59e0b',
    bg: '#1f180e',
    accent: '#fbbf24',
    visor: '#fcd34d',
    eye: '#fef3c7',
  },
  fallback: {
    ring: '#f43f5e',
    bg: '#211118',
    accent: '#fb7185',
    visor: '#fda4af',
    eye: '#ffe4e6',
  },
};

export const CharacterBuddyAvatar: React.FC<CharacterBuddyAvatarProps> = ({
  state,
  size = 'md',
}) => {
  const palette = STATE_PALETTE[state] || STATE_PALETTE.ready;
  const dim = size === 'sm' ? 36 : size === 'lg' ? 52 : 44;

  return (
    <div
      className="relative shrink-0 select-none flex items-center justify-center"
      style={{ width: dim, height: dim }}
      aria-hidden="true"
    >
      <svg
        viewBox="0 0 64 64"
        width={dim}
        height={dim}
        className="overflow-visible"
        role="img"
        aria-label={`Vera companion avatar (${state})`}
      >
        <defs>
          <clipPath id={`vera-clip-${size}-${state}`}>
            <circle cx="32" cy="32" r="28" />
          </clipPath>
        </defs>

        {/* Outer crisp medallion frame */}
        <circle
          cx="32"
          cy="32"
          r="29.5"
          fill={palette.bg}
          stroke={palette.ring}
          strokeWidth="1.75"
          strokeOpacity="0.85"
        />

        {/* Subtle rotating reticle arc while analyzing */}
        {state === 'analyzing' && (
          <circle
            cx="32"
            cy="32"
            r="26"
            fill="none"
            stroke={palette.visor}
            strokeWidth="1.5"
            strokeDasharray="12 10"
            strokeLinecap="round"
            className="origin-center animate-spin motion-reduce:animate-none"
            style={{ animationDuration: '4s' }}
          />
        )}

        {/* Character Portrait — Vera, Forensic Proof Companion */}
        <g clipPath={`url(#vera-clip-${size}-${state})`}>
          {/* Coat collar & shoulders */}
          <path
            d="M12 62 C13 49 21 44 32 44 C43 44 51 49 52 62 Z"
            fill="#1e293b"
            stroke="#334155"
            strokeWidth="1"
          />
          {/* High detective lapel V */}
          <path
            d="M24 46 L32 54 L40 46"
            fill="none"
            stroke={palette.accent}
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle cx="32" cy="57" r="1.4" fill={palette.visor} opacity="0.85" />

          {/* Back hair silhouette */}
          <path
            d="M17 33 C16 18 22 11 32 11 C42 11 48 18 47 33 L46 43 C42 40 38 39 32 39 C26 39 22 40 18 43 Z"
            fill="#0f172a"
          />

          {/* Face */}
          <path
            d="M21 27 C21 19 25.5 16 32 16 C38.5 16 43 19 43 27 C43 35.5 38.5 41.5 32 41.5 C25.5 41.5 21 35.5 21 27 Z"
            fill="#dbe4f0"
          />

          {/* Swept side fringe */}
          <path
            d="M19 25 C20 15 26 12 33 12 C40 12 45 16 45 24 C41 20 36 18 30 19 C26 20 22 22 19 25 Z"
            fill="#1e293b"
          />

          {/* Investigator Eyeglasses with analytic lens glint */}
          <rect
            x="22.5"
            y="24.5"
            width="8.5"
            height="6.2"
            rx="2.4"
            fill="#0f172a"
            fillOpacity="0.14"
            stroke="#0f172a"
            strokeWidth="1.5"
          />
          <rect
            x="33"
            y="24.5"
            width="8.5"
            height="6.2"
            rx="2.4"
            fill="#0f172a"
            fillOpacity="0.14"
            stroke="#0f172a"
            strokeWidth="1.5"
          />
          <line x1="31" y1="27.3" x2="33" y2="27.3" stroke="#0f172a" strokeWidth="1.5" />

          {/* Subtle lens highlight */}
          <line
            x1="24.2"
            y1="26.2"
            x2="26.3"
            y2="26.2"
            stroke={palette.visor}
            strokeWidth="1.2"
            strokeLinecap="round"
          />
          <line
            x1="34.7"
            y1="26.2"
            x2="36.8"
            y2="26.2"
            stroke={palette.visor}
            strokeWidth="1.2"
            strokeLinecap="round"
          />

          {/* Eyes reacting to state */}
          {state === 'analyzing' ? (
            <>
              <circle cx="27.8" cy="27.8" r="1.4" fill="#0f172a" />
              <circle cx="38.3" cy="27.8" r="1.4" fill="#0f172a" />
            </>
          ) : state === 'proof_verified' ? (
            <>
              <path d="M25 28.2 Q26.8 26.2 28.6 28.2" fill="none" stroke="#0f172a" strokeWidth="1.5" strokeLinecap="round" />
              <path d="M35.5 28.2 Q37.3 26.2 39.1 28.2" fill="none" stroke="#0f172a" strokeWidth="1.5" strokeLinecap="round" />
            </>
          ) : (
            <>
              <circle cx="26.8" cy="27.8" r="1.45" fill="#0f172a" />
              <circle cx="37.3" cy="27.8" r="1.45" fill="#0f172a" />
            </>
          )}

          {/* Expressive mouth per state */}
          {state === 'proof_verified' || state === 'path_highlighted' ? (
            <path
              d="M28.5 34.8 Q32 37.6 35.5 34.8"
              fill="none"
              stroke="#0f172a"
              strokeWidth="1.5"
              strokeLinecap="round"
            />
          ) : state === 'viewer_restricted' || state === 'fallback' ? (
            <path
              d="M29.2 35.8 Q32 34.8 34.8 35.8"
              fill="none"
              stroke="#0f172a"
              strokeWidth="1.45"
              strokeLinecap="round"
            />
          ) : state === 'analyzing' ? (
            <circle cx="32" cy="35.6" r="1.35" fill="#0f172a" />
          ) : (
            <path
              d="M29.2 35.2 Q32 36.8 34.8 35.2"
              fill="none"
              stroke="#0f172a"
              strokeWidth="1.45"
              strokeLinecap="round"
            />
          )}
        </g>

        {/* Bottom-right micro state emblem (never color-only: distinct glyph) */}
        <g transform="translate(46, 46)">
          <circle cx="7" cy="7" r="7.5" fill="#080C14" stroke={palette.ring} strokeWidth="1.4" />
          {state === 'proof_verified' && (
            <path
              d="M4.2 7.2 L6.2 9.2 L10.2 5"
              fill="none"
              stroke={palette.ring}
              strokeWidth="1.6"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
          {state === 'path_highlighted' && (
            <path
              d="M3.8 9.2 L6.8 5 L9.8 7.5"
              fill="none"
              stroke={palette.ring}
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
          {state === 'viewer_restricted' && (
            <rect
              x="4.5"
              y="6.2"
              width="5"
              height="4"
              rx="1"
              fill="none"
              stroke={palette.ring}
              strokeWidth="1.4"
            />
          )}
          {state === 'fallback' && (
            <path
              d="M7 4.2 L7 7.6 M7 9.8 L7 9.9"
              fill="none"
              stroke={palette.ring}
              strokeWidth="1.7"
              strokeLinecap="round"
            />
          )}
          {(state === 'ready' || state === 'analyzing') && (
            <circle cx="7" cy="7" r="2.2" fill={palette.ring} />
          )}
        </g>
      </svg>
    </div>
  );
};
