;;;; cli.lisp — the `marmot` command line, a client of the public API
;;;;
;;;; Whichever process holds an account — `marmot daemon`, `marmot watch`, or an
;;;; application that called MARMOT:START — also listens on $MARMOT_HOME/marmot.sock.
;;;; A `marmot` command that finds that socket forwards its arguments there and
;;;; prints the reply, so it runs inside the process that owns the account
;;;; instead of failing on the account lock.  Both paths run RUN-COMMAND.

(in-package #:marmot)

(defparameter *usage* "usage: marmot COMMAND [ARGS...]

A Marmot client: end-to-end encrypted group chats (MLS over Nostr relays), the
protocol White Noise speaks.  `marmot init' makes an account; while `marmot daemon'
or `marmot watch' holds it, the other commands run inside that process.

commands:
  init [--relay URL]... [--name NAME] [--nsec NSEC]
  daemon                      hold the account: sync in the background and
                              serve the other commands over a socket
  watch [SECONDS]             like daemon, printing what arrives
  whoami | sync | chats | keypackage
  create NAME [WHO...]        invite CHAT WHO...
  send CHAT TEXT...           messages CHAT [N]
  members CHAT                rename CHAT NAME
  remove CHAT WHO...          self-update CHAT
  promote CHAT WHO            demote CHAT WHO
  leave CHAT
  send-file CHAT FILE... [--caption TEXT] [--type MIME] [--server URL]
  fetch CHAT MESSAGE [INDEX] [--out PATH]
                              MESSAGE is a message id or a prefix of one
  help                        this text
WHO is an npub, a hex pubkey or a NIP-05 address (name@domain).
CHAT is a chat id, a unique prefix of one, or a chat name.

options:
  -h, --help                  this text

environment:
  MARMOT_HOME                 the account's directory (default ~/.local/share/cl-marmot/);
                              the account is MARMOT_HOME/account.sexp
  MARMOT_RELAY_TRANSPORT      pool (cl-nostr's threaded relay pool, the default on
                              SBCL) or direct (synchronous, the default on Modus)
  MARMOT_ALLOW_LOOPBACK_MEDIA 1 to allow Blossom servers on loopback addresses
  LISP                        the Lisp bin/marmot runs on (default: sbcl)
")

(defparameter *commands*
  '("init" "daemon" "watch" "whoami" "sync" "chats" "groups" "keypackage" "create" "invite"
    "send" "messages" "members" "rename" "remove" "self-update" "promote" "demote" "leave"
    "send-file" "fetch")
  "Every command MAIN accepts, besides help.")

(defun %out (fmt &rest args) (apply #'format t fmt args) (finish-output))

(defun %short (s) (subseq s 0 (min 12 (length s))))
(defun %npub (hex) (cl-marmot::npub-encode (cl-marmot::hex->octets hex)))
(defun %label (chat) (if (plusp (length (chat-name chat))) (chat-name chat) (%short (chat-id chat))))

(defvar *client* nil "The client the CLI is printing for (for display names).")

(defun %who (hex) (if *client* (display-name *client* hex) (%short (%npub hex))))

(defun %print-message (chat m)
  (%out "[~A] ~A: ~A~@[ (edited)~]~:[~; ~:*~{~A~^ ~}~]~%" (%label chat) (%who (message-sender m))
        (if (eql (message-kind m) 9)
            (message-content m)
            (format nil "(kind ~D) ~A" (message-kind m) (message-content m)))
        (message-edited-p m)
        (mapcar #'cdr (message-reactions m)))
  (dolist (a (message-attachments m))
    (if (attachment-valid-p a)
        (%out "    [~D] ~A  ~A  (fetch ~A ~D)~%" (attachment-index a) (attachment-filename a)
              (attachment-media-type a) (%short (message-id m)) (attachment-index a))
        (%out "    [~D] invalid attachment: ~A~%" (attachment-index a) (attachment-problem a)))))

(defun %print-event (e)
  (let ((chat (event-chat e)))
    (case (event-type e)
      ((:message :app-event) (%print-message chat (event-message e)))
      (:edit (%out "[~A] ~A edited a message: ~A~%" (%label chat) (%who (message-sender (event-message e)))
                   (message-content (event-message e))))
      (:reaction (%out "[~A] ~A reacted ~A~%" (%label chat) (%who (message-sender (event-message e)))
                       (message-content (event-message e))))
      (:joined (%out "[~A] joined (epoch ~D)~%" (%label chat) (chat-epoch chat)))
      (:epoch (%out "[~A] epoch ~D~%" (%label chat) (event-epoch e)))
      (:member-added (%out "[~A] + ~A~%" (%label chat) (%who (event-account e))))
      (:member-removed (%out "[~A] - ~A~%" (%label chat) (%who (event-account e))))
      (:renamed (%out "[~A] renamed to ~S~%" (%label chat) (event-name e)))
      (:removed (%out "[~A] you were removed~%" (%label chat)))
      (:commit-invalidated (%out "[~A] a competing commit won: epoch ~D was rolled back~%" (%label chat)
                                 (event-epoch e)))
      (:message-invalidated (%out "[~A] withdrawn (its branch lost): message ~A~%" (%label chat)
                                  (%short (or (event-message-id e) ""))))
      (:pending-superseded (%out "[~A] another member's commit took epoch ~D; ours was dropped~@[ (re-invite ~{~A~^, ~})~]~%"
                                 (%label chat) (event-epoch e) (mapcar #'%who (event-invitees e))))
      (:rejected (%out "[~A] rejected input: ~A~%" (%label chat) (event-reason e)))
      (t (%out "[~A] ~(~A~)~%" (%label chat) (event-type e))))))

(defun %parse-flags (args)
  "Split ARGS into (values flag-alist positional)."
  (let ((flags '()) (pos '()))
    (loop while args
          do (let ((a (pop args)))
               (if (and (> (length a) 2) (string= "--" a :end2 2))
                   (push (cons (subseq a 2) (pop args)) flags)
                   (push a pos))))
    (values (nreverse flags) (nreverse pos))))

(defun %text (words) (format nil "~{~A~^ ~}" words))

;;; ---------------------------------------------------------------------------
;;; Commands that run against an open client (locally or inside the daemon)

(defun run-command (client cmd args)
  "Run one CLI command against CLIENT, printing to *STANDARD-OUTPUT*.  Returns
the exit code."
  (let ((*client* client))
   (flet ((chat () (or (and (first args) (find-chat client (first args)))
                      (error 'marmot-error :message (format nil "no chat ~S" (first args))))))
    (cond
      ((string= cmd "whoami") (%out "~A~%~A~%relays: ~{~A~^ ~}~%" (npub client) (pubkey client) (relays client)))
      ((string= cmd "keypackage") (%out "published ~A~%" (publish-key-package client)))
      ((string= cmd "sync") (mapc #'%print-event (sync client)))
      ((member cmd '("chats" "groups") :test #'string=)
       (sync client)
       (dolist (c (chats client))
         (%out "~A  epoch ~3D  ~2D members  ~8A  ~A~%" (chat-id c) (chat-epoch c) (length (chat-members c))
               (cond ((not (chat-active-p c)) "removed") ((chat-leaving-p c) "leaving") (t "active"))
               (chat-name c))))
      ((string= cmd "create") (%out "created ~A~%" (chat-id (create-chat client (rest args) :name (or (first args) "")))))
      ((string= cmd "invite") (invite client (chat) (rest args)) (%out "invited~%"))
      ((string= cmd "remove") (remove-members client (chat) (rest args)) (%out "removed~%"))
      ((string= cmd "rename") (rename client (chat) (%text (rest args))) (%out "renamed~%"))
      ((string= cmd "promote") (promote client (chat) (second args)) (%out "promoted~%"))
      ((string= cmd "demote") (demote client (chat) (second args)) (%out "demoted~%"))
      ((string= cmd "leave") (leave client (chat)) (%out "leave requested~%"))
      ((string= cmd "self-update") (self-update client (chat)) (%out "epoch ~D~%" (chat-epoch (chat))))
      ((string= cmd "send") (send client (chat) (%text (rest args))) (%out "sent~%"))
      ((string= cmd "send-file")
       (multiple-value-bind (flags pos) (%parse-flags (rest args))
         (flet ((flag (n) (cdr (assoc n flags :test #'string=))))
           (unless pos (error 'marmot-error :message "send-file needs at least one file"))
           (let ((m (send-files client (chat) (mapcar #'pathname pos) :caption (or (flag "caption") "")
                                :media-type (flag "type") :server (flag "server"))))
             (%out "sent ~A~%" (%short (message-id m)))
             (dolist (a (message-attachments m))
               (%out "    [~D] ~A  ~A  ~A~%" (attachment-index a) (attachment-filename a)
                     (attachment-media-type a) (cdr (first (attachment-locators a)))))))))
      ((string= cmd "fetch")
       (multiple-value-bind (flags pos) (%parse-flags (rest args))
         (let* ((c (chat))
                (id (or (first pos) (error 'marmot-error :message "fetch needs a message id")))
                (matches (remove-if-not (lambda (m) (and (>= (length (message-id m)) (length id))
                                                         (string= id (message-id m) :end2 (length id))))
                                        (chat-messages c :kinds :all)))
                (m (if (= (length matches) 1)
                       (first matches)
                       (error 'marmot-error :message (format nil "~:[no~;more than one~] message ~A" matches id))))
                (out (cdr (assoc "out" flags :test #'string=))))
           (%out "saved ~A~%" (namestring (save-attachment client c m (if out (pathname out) (truename "."))
                                                           :index (if (second pos) (parse-integer (second pos)) 0)))))))
      ((string= cmd "messages")
       (sync client)
       (let ((c (chat)))
         (dolist (m (chat-messages c :limit (if (second args) (parse-integer (second args)) 20)))
           (%print-message c m))))
      ((string= cmd "members")
       (sync client)
       (let ((c (chat)))
         (dolist (m (chat-members c))
           (%out "~A  ~A~:[~; (admin)~]~:[~; (you)~]~%" (%npub m) (display-name client m)
                 (member m (chat-admins c) :test #'string=) (string= m (pubkey client))))))
      (t (error 'marmot-error :message (format nil "unknown command ~S (try `marmot --help`)" cmd))))
    0)))

;;; ---------------------------------------------------------------------------
;;; The socket.  One request per connection: a JSON array of strings (the
;;; arguments) on one line; the reply is {"code":N,"output":"..."}.

(defun %sock (name &rest args) (apply #'cl-marmot::%call "SB-BSD-SOCKETS" name args))

(defun %make-local-socket ()
  (make-instance (cl-marmot::%sym "SB-BSD-SOCKETS" "LOCAL-SOCKET") :type :stream))

(defun %socket-stream (socket)
  (%sock "SOCKET-MAKE-STREAM" socket :input t :output t :element-type 'character
                                     :external-format :utf-8 :buffering :full))

(defun %handle-request (client stream)
  (let* ((line (read-line stream nil nil))
         (argv (and line (ignore-errors (coerce (cl-marmot::parse-json line) 'list))))
         (code 1)
         (output (with-output-to-string (*standard-output*)
                   (cond ((not (and argv (every #'stringp argv))) (%out "error: bad request~%"))
                         ((member (first argv) '("init" "daemon" "watch") :test #'string=)
                          (%out "error: marmot is already running for this account~%"))
                         (t (setf code (handler-case (%locked (client) (run-command client (first argv) (rest argv)))
                                         (error (c) (%out "error: ~A~%" c) 1))))))))
    (write-line (cl-marmot::to-json (cl-marmot::jobj "code" code "output" output)) stream)
    (force-output stream)))

(defun serve (client)
  "Accept CLI commands on the account's socket (owner-only permissions)."
  (unless (client-server-thread client)
    (let ((path (socket-path (client-home client)))
          (socket (%make-local-socket)))
      ;; we hold the account lock, so any socket file here is a leftover
      (when (probe-file path) (ignore-errors (delete-file path)))
      (%sock "SOCKET-BIND" socket path)
      (cl-marmot::chmod-private path)
      (%sock "SOCKET-LISTEN" socket 8)
      (setf (client-server-socket client) socket
            (client-server-thread client)
            (bt:make-thread
             (lambda ()
               (loop
                 (let ((conn (handler-case (%sock "SOCKET-ACCEPT" socket) (error () (return)))))
                   (when conn
                     (handler-case (let ((s (%socket-stream conn)))
                                     (unwind-protect (%handle-request client s)
                                       (ignore-errors (close s))))
                       (error (c) (format *error-output* "~&marmot: socket request failed: ~A~%" c)))
                     (ignore-errors (%sock "SOCKET-CLOSE" conn))))))
             :name "marmot socket"))))
  client)

(defun stop-serving (client)
  "Stop accepting CLI commands on the account's socket."
  (let ((socket (client-server-socket client)) (thread (client-server-thread client)))
    (when socket
      (ignore-errors (%sock "SOCKET-CLOSE" socket))
      (when thread (ignore-errors (bt:join-thread thread)))
      (ignore-errors (delete-file (socket-path (client-home client))))
      (setf (client-server-socket client) nil (client-server-thread client) nil)))
  client)

(defun %forward (home argv)
  "Send ARGV to the process serving HOME.  Returns the exit code, or NIL when
nothing is listening."
  (let ((path (socket-path home)))
    (when (probe-file path)
      (let ((socket (%make-local-socket)))
        (when (handler-case (progn (%sock "SOCKET-CONNECT" socket path) t)
                (error () (ignore-errors (%sock "SOCKET-CLOSE" socket)) nil))
          (let ((s (%socket-stream socket)))
            (unwind-protect
                 (progn (write-line (cl-marmot::to-json (coerce argv 'simple-vector)) s)
                        (force-output s)
                        (let* ((reply (cl-marmot::parse-json (read-line s)))
                               (output (cl-marmot::jget reply "output")))
                          (write-string output) (finish-output)
                          (cl-marmot::jget reply "code")))
              (ignore-errors (close s))
              (ignore-errors (%sock "SOCKET-CLOSE" socket)))))))))

;;; ---------------------------------------------------------------------------
;;; Entry point

(defun main (args)
  "The `marmot` command: run ARGS (a list of strings) and RETURN the exit code, never
quitting.  bin/marmot quits with it; a Lisp machine calls (marmot:main '(\"--help\")).
--help prints usage on stdout (0); a missing or unknown command prints it on stderr (2);
a failure prints a message (1)."
  (let ((cmd (first args)))
    (cond ((member cmd '("help" "-h" "--help") :test #'equal)
           (%out "~A" *usage*) 0)
          ((not (member cmd *commands* :test #'equal))
           (format *error-output* "marmot: ~:[no command given~;~:*unknown command ~S~]~%~%~A"
                   cmd *usage*)
           (finish-output *error-output*)
           2)
          (t (handler-case (%cli args)
               (error (c)
                 (finish-output)
                 (format *error-output* "marmot: ~A~%" c) (finish-output *error-output*)
                 1))))))

(defun cli-main (args)
  "MAIN under its old name (modus/marmot-cli.lisp and older callers)."
  (main args))

(defun %hold (client seconds print)
  "Run as the account's owner: background sync + socket, until SECONDS pass (or forever)."
  (when print (add-handler client (lambda (e) (let ((*client* client)) (%print-event e)))))
  (start client :serve t)
  (if seconds
      (sleep seconds)
      (loop (sleep 3600)))
  0)

(defun %absolute-paths (args)
  "File arguments of send-file / fetch, made absolute: a daemon has its own cwd."
  (let ((cmd (first args)))
    (flet ((absolute (p) (namestring (merge-pathnames p (truename "."))))
           (flag-p (a) (and (> (length a) 2) (string= "--" a :end2 2))))
      (cond ((string= cmd "send-file")
             ;; send-file CHAT FILE... --flag VALUE: files are the non-flag words after CHAT
             (loop for (a . more) on args
                   for i from 0
                   for after-flag = nil then (flag-p prev)
                   for prev = a
                   collect (if (and (>= i 2) (not (flag-p a)) (not after-flag)) (absolute a) a)))
            ((string= cmd "fetch")
             (let* ((pos (position "--out" args :test #'string=))
                    (out (and pos (nth (1+ pos) args))))
               (append (if pos (subseq args 0 pos) args)
                       (list "--out" (if out (absolute out) (namestring (truename "."))))
                       (and pos (nthcdr (+ pos 2) args)))))
            (t args)))))

(defun %cli (args)
  (let* ((args (if args (%absolute-paths args) args))
         (cmd (first args)) (rest (rest args)) (home (default-home)))
    (cond
      ((string= cmd "init")
       (multiple-value-bind (flags) (%parse-flags rest)
         (let ((client (create-account :home home
                                       :relays (mapcar #'cdr (remove "relay" flags :key #'car :test-not #'string=))
                                       :name (cdr (assoc "name" flags :test #'string=))
                                       :nsec (cdr (assoc "nsec" flags :test #'string=)))))
           (%out "~A~%" (npub client))
           (close-account client)
           0)))
      ((and (not (member cmd '("daemon" "watch") :test #'string=)) (%forward home args)))
      (t
       (let ((client (open-account home)))
         (unwind-protect
              (cond ((string= cmd "daemon") (%hold client nil nil))
                    ((string= cmd "watch") (%hold client (if rest (parse-integer (first rest)) nil) t))
                    (t (run-command client cmd rest)))
           (close-account client)))))))
