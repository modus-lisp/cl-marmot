;;;; cli-tests.lisp — the `marmot` command's argument handling, in the image.
;;;;
;;;; Calls MARMOT:MAIN the way bin/marmot does, minus the process.  Every case here
;;;; returns before an account is opened or a relay contacted.

(in-package #:cl-marmot/test)

(defun %call-main (&rest args)
  "MARMOT:MAIN on ARGS => (values exit-code stdout stderr)."
  (let* ((err (make-string-output-stream))
         (code nil)
         (out (with-output-to-string (*standard-output*)
                (let ((*error-output* err)) (setf code (marmot:main args))))))
    (values code out (get-output-stream-string err))))

(deftest cli-help ()
  (dolist (flag '("--help" "-h" "help"))
    (multiple-value-bind (code out err) (%call-main flag)
      (is (eql code 0) (format nil "~A: exit 0" flag))
      (is (eql 0 (search "usage: marmot" out)) (format nil "~A: usage on stdout" flag))
      (is (string= err "") (format nil "~A: nothing on stderr" flag)))))

(deftest cli-bad-arguments ()
  (multiple-value-bind (code out err) (%call-main "frobnicate")
    (is (eql code 2) "unknown command: exit 2")
    (is (string= out "") "unknown command: nothing on stdout")
    (is (search "unknown command \"frobnicate\"" err) "unknown command: a one-line error")
    (is (search "usage: marmot" err) "unknown command: usage on stderr"))
  (multiple-value-bind (code out err) (%call-main)
    (is (eql code 2) "no command: exit 2")
    (is (string= out "") "no command: nothing on stdout")
    (is (search "usage: marmot" err) "no command: usage on stderr")))

