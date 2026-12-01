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

;;; bin/marmot-modus is a launcher on the host Lisp that starts a Modus process, so its
;;; body lives in the file, not the system: run it the way a person does, on $LISP.
(deftest cli-marmot-modus-launcher ()
  (flet ((run (&rest args)
           (multiple-value-bind (out err code)
               (uiop:run-program (list* (or (uiop:getenv "LISP") "sbcl") "--script"
                                        (namestring (asdf:system-relative-pathname
                                                     "cl-marmot" "bin/marmot-modus"))
                                        args)
                                 :output :string :error-output :string :ignore-error-status t)
             (values code out err))))
    (multiple-value-bind (code out) (run "--help")
      (is (eql code 0) "marmot-modus --help: exit 0")
      (is (eql 0 (search "usage: marmot-modus" out)) "marmot-modus --help: usage on stdout"))
    (multiple-value-bind (code out err) (run)
      (is (eql code 2) "marmot-modus with no command: exit 2")
      (is (string= out "") "marmot-modus with no command: nothing on stdout")
      (is (search "usage: marmot-modus" err) "marmot-modus with no command: usage on stderr"))))
