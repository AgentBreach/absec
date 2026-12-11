function Comment({ body }) {
  // ruleid: absec-js-react-dangerous-html
  return <div dangerouslySetInnerHTML={{ __html: body }} />;
}
function Safe({ body }) {
  // ok: absec-js-react-dangerous-html
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(body) }} />;
}
