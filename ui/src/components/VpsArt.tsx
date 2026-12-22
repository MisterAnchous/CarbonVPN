import { memo } from 'react';

export const VpsArt = memo(function VpsArt() {
  return (<svg className="art" viewBox="0 0 400 322" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
<defs>
<linearGradient id="vps-top" x1="0" x2=".95" y1=".2" y2=".6"><stop stopColor="var(--edge)"/><stop offset=".43" stopColor="var(--plate)"/><stop offset="1" stopColor="var(--face)"/></linearGradient>
<linearGradient id="vps-lip"><stop stopColor="var(--wire)"/><stop offset=".45" stopColor="var(--shine)"/><stop offset="1" stopColor="var(--edge)"/></linearGradient>
<linearGradient id="vps-face"><stop stopColor="var(--face)"/><stop offset=".03" stopColor="var(--plate)"/><stop offset=".45" stopColor="var(--face)"/><stop offset=".49" stopColor="var(--plate)"/><stop offset=".53" stopColor="var(--shade)"/><stop offset=".955" stopColor="var(--shade)"/><stop offset="1" stopColor="var(--face)"/></linearGradient>
<linearGradient id="vps-lit"><stop stopColor="var(--wire)"/><stop offset=".38" stopColor="var(--shine)"/><stop offset=".69" stopColor="var(--a)"/><stop offset="1" stopColor="var(--wire)"/></linearGradient>
<radialGradient id="vps-haze"><stop stopColor="var(--a)" stopOpacity=".31"/><stop offset="1" stopColor="var(--a)" stopOpacity="0"/></radialGradient>
<filter id="vps-blur"><feGaussianBlur stdDeviation="3.3"/></filter>
<pattern id="vps-grid" width="56" height="28" patternUnits="userSpaceOnUse"><path d="M0 0 56 28M56 0 0 28" stroke="var(--a)" opacity=".17" strokeWidth=".8"/></pattern>
<radialGradient id="vps-mat"><stop stopColor="#fff"/><stop offset=".58" stopColor="#fff"/><stop offset="1"/></radialGradient>
<mask id="vps-matMask"><ellipse cx="200" cy="208" rx="225" ry="115" fill="url(#vps-mat)"/></mask>
<path id="vps-boxTop" d="M102 91 Q92 85 102 79L187 37Q200 31 213 37L298 79Q308 85 298 91L213 134Q200 140 187 134Z"/>
<path id="vps-rim" d="M98 89Q98 93 105 96L188 138Q200 144 212 138L295 96Q302 93 302 89"/>
<path id="vps-wires" d="M-10 262L65 224L99 224L143 202M-10 160L56 193L91 193L136 215M80 327L80 298L166 255M410 175L343 208L319 208L278 228M322 317L322 302L229 256M410 283L371 264L353 264L283 229"/>
<g id="vps-unit">
<path d="M97 85V113Q97 118 105 122L188 164Q200 170 212 164L295 122Q303 118 303 113V85" fill="url(#vps-face)" stroke="var(--edge)"/>
<use href="#vps-boxTop" fill="url(#vps-top)" stroke="url(#vps-lip)" strokeWidth="1.25"/>
<use href="#vps-rim" stroke="var(--shade)" strokeWidth="1.5"/>
<g className="led">
<use href="#vps-rim" stroke="url(#vps-lit)" strokeWidth="2"/>
<use href="#vps-rim" stroke="var(--a)" filter="url(#vps-blur)" strokeWidth="4" opacity=".8"/>
<path d="M112 110L120 114" stroke="var(--shine)" strokeWidth="3.5" strokeLinecap="round"/>
<path d="M112 110L120 114" stroke="var(--a)" strokeWidth="5" filter="url(#vps-blur)" strokeLinecap="round"/>
<circle cx="130" cy="119" r="1.9" fill="var(--wire)"/><circle cx="137" cy="122.5" r="1.9" fill="var(--wire)"/>
</g>
<path d="M155 127v9m4-7v9m4-7v9m4-7v9m4-7v9m4-7v9m4-7v9m4-7v9" stroke="var(--shade)" strokeWidth="2" strokeLinecap="round"/>
<path d="M220 141L285 109V115L220 148Z" fill="var(--bg)" stroke="var(--edge)" strokeWidth=".8"/>
<path d="M225 142L276 117" stroke="var(--plate)" strokeLinecap="round" strokeWidth="1.5" strokeDasharray="2 3"/>
</g></defs>
<ellipse cx="200" cy="168" rx="196" ry="153" fill="url(#vps-haze)"/>
<rect width="400" height="322" mask="url(#vps-matMask)" fill="url(#vps-grid)"/>
<use href="#vps-wires" stroke="var(--edge)" strokeWidth="1.1"/>
<use href="#vps-wires" stroke="var(--a)" strokeWidth="2" strokeDasharray="19 122" className="wave"/>
<g stroke="var(--a)" strokeWidth="1.2" fill="var(--face)"><circle cx="65" cy="224" r="3.4"/><circle cx="56" cy="193" r="3.4"/><circle cx="343" cy="208" r="3.4"/><circle cx="353" cy="264" r="3.4"/><circle cx="80" cy="298" r="3.4"/><circle cx="322" cy="302" r="3.4"/></g>
<use href="#vps-boxTop" transform="translate(-28 117) scale(1.14)" fill="var(--bg)" stroke="var(--edge)" strokeWidth="1.2"/>
<use href="#vps-boxTop" transform="translate(-14 122) scale(1.07)" fill="var(--plate)" stroke="var(--wire)"/>
<g className="rack">
<g className="tray t1"><use href="#vps-unit" y="95"/></g>
<g className="tray t2"><use href="#vps-unit" y="49"/></g>
<g className="tray t3"><use href="#vps-unit" y="3"/>
<g transform="translate(200 87) scale(1.17 .7) rotate(-35)" strokeLinejoin="round" strokeLinecap="round"><path d="M0 -31L29 -20 25 6 Q23 19 0 34Q-23 19 -25 6L-29 -20Z" fill="var(--edge)" stroke="var(--a)" strokeWidth="3.5"/><path d="M-13 0 -3 10 15 -10" stroke="var(--shine)" strokeWidth="5"/></g></g>
</g></svg>);
});
