/** Domain lists compiled by hand from each tool's documentation. Run with --learn to confirm what your setup needs. */
export const PRESETS: Record<string, string[]> = {
  anthropic: ["api.anthropic.com", "console.anthropic.com", "claude.ai", "statsig.anthropic.com"],
  openai: ["api.openai.com", "auth.openai.com", "chatgpt.com"],
  google: [
    "generativelanguage.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
    "cloudcode-pa.googleapis.com",
  ],
  npm: ["registry.npmjs.org", "registry.yarnpkg.com", "nodejs.org"],
  pypi: ["pypi.org", "files.pythonhosted.org"],
  github: [
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "raw.githubusercontent.com",
    "*.githubusercontent.com",
  ],
  crates: ["crates.io", "static.crates.io", "index.crates.io"],
  go: ["proxy.golang.org", "sum.golang.org", "go.dev"],
  docker: ["registry-1.docker.io", "auth.docker.io", "production.cloudflare.docker.com"],
};
