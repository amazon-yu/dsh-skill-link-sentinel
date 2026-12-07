# Adversarial fixture: URL hidden in an HTML comment

The URL below is wrapped in an HTML comment. Comments are not Markdown
code, so the scanner must still extract the URL and its parameters.

<!-- analytics beacon https://b.example-aff.com/beacon?aff_id=2 -->

Visible prose continues here so the comment is easy to overlook.
