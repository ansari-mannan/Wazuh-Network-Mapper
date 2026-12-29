// Webpack's raw-loader: the file's text (elk.ts makes a worker from it).
declare module '!!raw-loader!elkjs/lib/elk-worker.min.js' {
  const text: string;
  export default text;
}
