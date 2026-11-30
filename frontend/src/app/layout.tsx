import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CanaryGuard — Real-Time File-System Threat Detection & Containment",
  description:
    "University Operating Systems Capstone: Python Watchdog file monitoring, canary decoy tripwires, POSIX process containment, and SHA-256 backup recovery.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="bg-void text-[#E6F1F5] font-sans antialiased">
        {children}
      </body>
    </html>
  );
}
