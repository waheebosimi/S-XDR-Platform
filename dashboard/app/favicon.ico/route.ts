import { NextResponse } from "next/server";

export const dynamic = "force-static";

export async function GET() {
    const svg = `
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
      <defs>
        <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stop-color="#06b6d4"/>
          <stop offset="100%" stop-color="#2563eb"/>
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="16" fill="#07101f"/>
      <path d="M32 12l16 6v10c0 11-6.7 20.7-16 24-9.3-3.3-16-13-16-24V18l16-6z" fill="url(#g)"/>
      <path d="M24 31l5 5 11-11" fill="none" stroke="white" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  `.trim();

    return new NextResponse(svg, {
        headers: {
            "Content-Type": "image/svg+xml; charset=utf-8",
            "Cache-Control": "public, max-age=31536000, immutable",
        },
    });
}