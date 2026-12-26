export default [{
  files: ["src/**/*.js", "test/**/*.js"],
  languageOptions: {
    ecmaVersion: "latest",
    sourceType: "module",
    globals: { Buffer: "readonly", fetch: "readonly" },
  },
  rules: {
    "no-undef": "error",
    "no-unused-vars": ["error", { args: "none", caughtErrors: "none", varsIgnorePattern: "^_" }],
  },
}];
