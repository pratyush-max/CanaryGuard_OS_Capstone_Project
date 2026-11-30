import type { NextConfig } from "next";

const apiTarget = process.env.CANARYGUARD_API_URL || "http://127.0.0.1:5000";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  async rewrites() {
    return [
      {
        source: "/api/:path*",
        destination: `${apiTarget}/api/:path*`,
      },
    ];
  },
};

export default nextConfig;
