/** @type {import('next').NextConfig} */
const API = process.env.CHIMERA_API_BASE_URL || "http://127.0.0.1:8000";
const nextConfig = {
  output: "standalone",
  reactStrictMode: true,
  async rewrites() {
    // Proxy API calls through Next so the browser talks same-origin and the
    // backend URL stays server-side configurable.
    return [{ source: "/api/:path*", destination: `${API}/api/:path*` }];
  },
};
export default nextConfig;
