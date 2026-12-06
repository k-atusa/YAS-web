import { KeysTab } from "./components/tabs/KeysTab";
import { formatBytes, truncateKey } from "./helpers";
import { IconContacts, IconKey, IconEncrypt, IconDecrypt } from "./icons";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import SparkMD5 from "spark-md5";
import { toast } from "sonner";
import { Toaster } from "./components/ui/sonner";
import {
	getAccountByUsername,
	getMyPrivateKeyVault,
	getLoginParams,
	verifyPassword,
	deleteAccount,
	login as loginApi,
	saveAccount,
	signup,
	listContacts,
	createContact,
	deleteContact,
	getWebAuthnRegisterOptions,
	verifyWebAuthnRegistration,
	getWebAuthnAuthenticateOptions,
	verifyWebAuthnAuthentication,
	getWebAuthnLoginOptions,
	verifyWebAuthnLogin,
	listWebAuthnCredentials,
	deleteWebAuthnCredential,
	updateWebAuthnCredentialMasterKey,
} from "./api";
import {
	buildAccountPayload,
	decryptStoredPrivateKeyClient,
	generateKeyPair,
	generateRandomMasterKey,
	generateRandomAuthSalt,
	deriveAccountAuthVerifier,
	validateKeyPair,
	cleanBase64Key,
	formatUsagKey,
	encryptOpsec,
	decryptOpsecPw,
	decryptOpsecPub,
	detectAuthMode,
	base64ToU8,
	encode64WithSplit,
	registerWebAuthnCredential,
	authenticateWithWebAuthn,
	isWebAuthnAvailable,
	deriveDeterministicR0,
	encryptMasterKeyWithPasskey,
	decryptMasterKeyWithPasskey,
} from "./crypto";
import type { EncAlgo, AuthMode, DecryptResult, KeyProtectionSecret } from "./crypto";
import type { AccountRecord, ContactRecord, PasskeyCredentialItem } from "./types";


/* ─── App ─── */

type Tab = "contacts" | "keys" | "encrypt" | "decrypt";

const TAB_INDEX: Record<Tab, number> = {
	keys: 0,
	contacts: 1,
	encrypt: 2,
	decrypt: 3,
};

const USERNAME_REGEX = /^[A-Za-z][A-Za-z0-9]{1,15}$/;
const USERNAME_RULE_MESSAGE = "아이디는 영문으로 시작하는 2~16자의 영문·숫자만 사용할 수 있습니다 (한글·특수문자·공백 불가).";

function validatePasswordStrength(password: string): string | null {
	if (password.length < 10) {
		return "비밀번호는 최소 10자 이상이어야 합니다";
	}
	const hasUpper = /[A-Z]/.test(password);
	const hasLower = /[a-z]/.test(password);
	const hasNumber = /[0-9]/.test(password);
	const hasSpecial = /[^A-Za-z0-9]/.test(password);
	if (!hasUpper || !hasLower || !hasNumber || !hasSpecial) {
		return "비밀번호가 약합니다: 대문자, 소문자, 숫자, 특수문자를 포함해주세요";
	}
	return null;
}

const App = () => {
	/* Auth */
	const [authToken, setAuthToken] = useState<string | null>(() => localStorage.getItem("authToken"));
	const [authUsername, setAuthUsername] = useState<string | null>(() => localStorage.getItem("authUsername"));
	const [view, setView] = useState<"landing" | "login" | "signup">("landing");
	const [loginUsername, setLoginUsername] = useState("");
	const [loginPass, setLoginPass] = useState("");
	const [loginPassConfirm, setLoginPassConfirm] = useState("");
	const [loginBusy, setLoginBusy] = useState(false);

	/* Key mgmt */
	const [username, setUsername] = useState("");
	const [publicKeyPem, setPublicKeyPem] = useState("");
	const [privateKeyPem, setPrivateKeyPem] = useState("");
	const [status, setStatus] = useState<string | null>(null);
	const [error, setError] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);
	const [tab, setTab] = useState<Tab>("keys");
	const [tabDirection, setTabDirection] = useState<"left" | "right" | "none">("none");
	const [storedAccount, setStoredAccount] = useState<AccountRecord | null>(null);
	const [showKeySection, setShowKeySection] = useState(true);
	const [copyPublicStatus, setCopyPublicStatus] = useState<"idle" | "copied" | "error">("idle");
	const [copyPrivateStatus, setCopyPrivateStatus] = useState<"idle" | "copied" | "error">("idle");
	const [keyGenStep, setKeyGenStep] = useState(1);

	/* Contacts */
	const [contacts, setContacts] = useState<ContactRecord[]>([]);
	const [contactsLoading, setContactsLoading] = useState(false);
	const [contactForm, setContactForm] = useState({ contactUsername: "", notes: "" });
	const [contactError, setContactError] = useState<string | null>(null);
	const [contactBusy, setContactBusy] = useState(false);
	const [contactModalOpen, setContactModalOpen] = useState(false);
	const [contactModalClosing, setContactModalClosing] = useState(false);
	const [contactModalMode, setContactModalMode] = useState<"add" | "edit">("add");
	const [editingContactMeta, setEditingContactMeta] = useState<{ id: string; username: string } | null>(null);
	const [contactModalError, setContactModalError] = useState<string | null>(null);
	const closeModalTimer = useRef<number | null>(null);

	/* Encrypt */
	const [encryptAuthMode, setEncryptAuthMode] = useState<AuthMode>("password");
	const [encryptEncAlgo, setEncryptEncAlgo] = useState<EncAlgo>("gcm1");
	const [encryptPassword, setEncryptPassword] = useState("");
	const [encryptRecipientId, setEncryptRecipientId] = useState<string>("");
	const [encryptMsg, setEncryptMsg] = useState("");
	const [encryptSmsg, setEncryptSmsg] = useState("");
	const [encryptMode, setEncryptMode] = useState<"text" | "file">("file");
	const [encryptFile, setEncryptFile] = useState<File | null>(null);
	const [isFileDragActive, setIsFileDragActive] = useState(false);
	const [encryptSignWithKey, setEncryptSignWithKey] = useState(false);
	const [encryptBusy, setEncryptBusy] = useState(false);
	const [encryptStatus, setEncryptStatus] = useState<string | null>(null);
	const [encryptError, setEncryptError] = useState<string | null>(null);
	const [encryptedBlob, setEncryptedBlob] = useState<Uint8Array | null>(null);
	const [copyEncryptedStatus, setCopyEncryptedStatus] = useState<"idle" | "copied" | "error">("idle");
	const [encryptStep, setEncryptStep] = useState(1);

	/* Decrypt */
	const [decryptMode, setDecryptMode] = useState<"file" | "text">("file");
	const [decryptPayloadInput, setDecryptPayloadInput] = useState("");
	const [decryptPayloadFile, setDecryptPayloadFile] = useState<File | null>(null);
	const [isDecryptFileDragActive, setIsDecryptFileDragActive] = useState(false);
	const [decryptPassword, setDecryptPassword] = useState("");
	const [decryptPrivateKeyInput, setDecryptPrivateKeyInput] = useState("");
	const [decryptPrivateKeySource, setDecryptPrivateKeySource] = useState<"security" | "manual">("security");
	const [decryptPeerPublicKey, setDecryptPeerPublicKey] = useState("");
	const [decryptPeerKeySource, setDecryptPeerKeySource] = useState<"contact" | "manual">("contact");
	const [decryptSelectedContactId, setDecryptSelectedContactId] = useState("");
	const [decryptDetected, setDecryptDetected] = useState<{ mode: AuthMode; algo: string; msg: string } | null>(null);
	const [decryptBusy, setDecryptBusy] = useState(false);
	const [decryptStatus, setDecryptStatus] = useState<string | null>(null);
	const [decryptError, setDecryptError] = useState<string | null>(null);
	const [decryptedResult, setDecryptedResult] = useState<DecryptResult | null>(null);
	const [decryptStep, setDecryptStep] = useState(1);
	const [copySecretStatus, setCopySecretStatus] = useState<"idle" | "copied" | "error">("idle");

	/* WebAuthn & Zero-Knowledge Session (R0 held only in volatile memory) */
	const [webauthnAvailable, setWebauthnAvailable] = useState(() => isWebAuthnAvailable());
	const [webauthnAuthBusy, setWebauthnAuthBusy] = useState(false);
	const [passkeys, setPasskeys] = useState<PasskeyCredentialItem[]>([]);
	const [passkeysBusy, setPasskeysBusy] = useState(false);
	const [r0Secret, setR0Secret] = useState<Uint8Array | null>(null);
	const [passphrasePrompt, setPassphrasePrompt] = useState<{
		isOpen: boolean;
		title: string;
		description?: string;
		inputLabel?: string;
		inputPlaceholder?: string;
		inputOptional?: boolean;
		hideSecretInput?: boolean;
		confirmLabel?: string;
		danger?: boolean;
		extraInputLabel?: string;
		extraInputPlaceholder?: string;
		isPassphraseCreation?: boolean;
		resolve: (value: { secret: string; extra?: string } | null) => void;
	} | null>(null);
	const [passphraseInput, setPassphraseInput] = useState("");
	const [passphraseExtraInput, setPassphraseExtraInput] = useState("");
	const [isGeneratingPassphrase, setIsGeneratingPassphrase] = useState(false);
	const [passphraseCopyStatus, setPassphraseCopyStatus] = useState<"idle" | "copied">("idle");
	const [showMaskedPassword, setShowMaskedPassword] = useState(false);

	/* Theme */
	const [themeMode, setThemeMode] = useState<"system" | "light" | "dark">(() => {
		return (localStorage.getItem("themeMode") as "system" | "light" | "dark") || "system";
	});
	const [resolvedDark, setResolvedDark] = useState(() => {
		const saved = localStorage.getItem("themeMode") || "system";
		if (saved === "dark") return true;
		if (saved === "light") return false;
		return window.matchMedia("(prefers-color-scheme: dark)").matches;
	});

	/* Navigation refs */
	const navInnerRef = useRef<HTMLDivElement>(null);
	const navContactsRef = useRef<HTMLButtonElement>(null);
	const navKeysRef = useRef<HTMLButtonElement>(null);
	const navEncryptRef = useRef<HTMLButtonElement>(null);
	const navDecryptRef = useRef<HTMLButtonElement>(null);
	const encryptFileInputRef = useRef<HTMLInputElement>(null);
	const decryptFileInputRef = useRef<HTMLInputElement>(null);
	const [pressedTab, setPressedTab] = useState<Tab | null>(null);
	/* Tooltip */
	const [showUsernameTooltip, setShowUsernameTooltip] = useState(false);
	const [showSigningTooltip, setShowSigningTooltip] = useState(false);

	/* ─── Effects ──── */

	useEffect(() => {
		return () => {
			if (closeModalTimer.current) {
				window.clearTimeout(closeModalTimer.current);
				closeModalTimer.current = null;
			}
		};
	}, []);

	/* Theme sync */
	useEffect(() => {
		const mq = window.matchMedia("(prefers-color-scheme: dark)");
		const handler = (e: MediaQueryListEvent) => {
			if (themeMode === "system") setResolvedDark(e.matches);
		};
		mq.addEventListener("change", handler);
		return () => mq.removeEventListener("change", handler);
	}, [themeMode]);

	useEffect(() => {
		localStorage.setItem("themeMode", themeMode);
		if (themeMode === "system") {
			setResolvedDark(window.matchMedia("(prefers-color-scheme: dark)").matches);
		} else {
			setResolvedDark(themeMode === "dark");
		}
	}, [themeMode]);

	useEffect(() => {
		document.documentElement.setAttribute("data-theme", resolvedDark ? "dark" : "light");
	}, [resolvedDark]);

	/* Animate navigation pill position + squish */
	const updateNavHighlight = () => {
		const refMap: Record<Tab, React.RefObject<HTMLButtonElement | null>> = { contacts: navContactsRef, keys: navKeysRef, encrypt: navEncryptRef, decrypt: navDecryptRef };
		const activeEl = refMap[tab]?.current;
		const inner = navInnerRef.current;
		if (!activeEl || !inner) return;

		const size = activeEl.offsetWidth;
		const activeX = activeEl.offsetLeft;
		let x = activeX;
		let w = size;

		if (pressedTab && pressedTab !== tab) {
			const pressedEl = refMap[pressedTab]?.current;
			if (pressedEl) {
				const pressedX = pressedEl.offsetLeft;
				const distance = Math.abs(pressedX - activeX);
				const stretch = Math.min(distance * 0.25, 22);
				if (pressedX > activeX) {
					w = size + stretch;
				} else {
					x = activeX - stretch;
					w = size + stretch;
				}
			}
		}

		inner.style.setProperty('--nav-active-x', `${x}px`);
		inner.style.setProperty('--nav-active-y', `${activeEl.offsetTop}px`);
		inner.style.setProperty('--nav-active-w', `${w}px`);
	};

	const canLogin = Boolean(loginUsername && loginPass && (view === "login" || loginPass === loginPassConfirm));
	const canUpload = Boolean(username && publicKeyPem && privateKeyPem);
	const isAuthed = Boolean(authToken);

	useLayoutEffect(updateNavHighlight, [tab, pressedTab, isAuthed]);

	const encryptedFileName = useMemo(() => {
		if (!encryptedBlob) return "";
		const md5Hash = SparkMD5.ArrayBuffer.hash(
			encryptedBlob.buffer.slice(encryptedBlob.byteOffset, encryptedBlob.byteOffset + encryptedBlob.byteLength) as ArrayBuffer
		);
		return `secure_file_${md5Hash.substring(0, 6)}.yas`;
	}, [encryptedBlob]);

	function triggerEncryptedBlobDownload(data: Uint8Array, fileName: string) {
		const blob = new Blob(
			[data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer],
			{ type: "application/octet-stream" }
		);
		const url = URL.createObjectURL(blob);
		const link = document.createElement("a");
		link.href = url;
		link.download = fileName;
		link.click();
		URL.revokeObjectURL(url);
	}

	useEffect(() => {
		if (!encryptedBlob || !encryptedFileName) return;
		triggerEncryptedBlobDownload(encryptedBlob, encryptedFileName);
	}, [encryptedBlob, encryptedFileName]);

	useEffect(() => {
		if (authToken) {
			localStorage.setItem("authToken", authToken);
			if (authUsername) localStorage.setItem("authUsername", authUsername);
		} else {
			localStorage.removeItem("authToken");
			localStorage.removeItem("authUsername");
		}
	}, [authToken, authUsername]);

	useEffect(() => {
		let cancelled = false;
		async function loadContacts() {
			if (!authToken) {
				if (!cancelled) { setContacts([]); setContactsLoading(false); }
				return;
			}
			if (!cancelled) { setContactsLoading(true); setContactError(null); }
			try {
				const items = await listContacts(authToken);
				if (!cancelled) {
					setContacts(items);
				}
			} catch (err) {
				const msg = (err as Error).message || "연락처 불러오기 실패";
				if (msg === "TOKEN_EXPIRED") { handleSignOut(); return; }
				if (!cancelled) setContactError(msg);
			} finally {
				if (!cancelled) setContactsLoading(false);
			}
		}
		loadContacts();
		return () => { cancelled = true; };
	}, [authToken]);

	async function refreshPasskeys(token?: string | null) {
		const activeToken = token ?? authToken;
		if (!activeToken) {
			setPasskeys([]);
			return;
		}
		try {
			const creds = await listWebAuthnCredentials(activeToken);
			setPasskeys(creds);
		} catch (err) {
			if ((err as Error).message === "TOKEN_EXPIRED") {
				handleSignOut();
				return;
			}
			console.error("Failed to load passkeys:", err);
		}
	}

	useEffect(() => {
		setWebauthnAvailable(isWebAuthnAvailable());
		if (!authToken) {
			setPasskeys([]);
			return;
		}
		void refreshPasskeys(authToken);
	}, [authToken]);

	useEffect(() => {
		if (authUsername) setUsername(authUsername);
		else setUsername("");
	}, [authUsername]);

	useEffect(() => {
		let cancelled = false;
		const snap = authUsername?.trim();
		setStoredAccount(null);
		setShowKeySection(true);
		setPublicKeyPem("");
		setPrivateKeyPem("");
		setCopyPrivateStatus("idle");
		if (!snap) return () => { cancelled = true; };

		async function loadStored() {
			try {
				const record = await getAccountByUsername(snap as string);
				if (!cancelled && authUsername === snap) {
					setStoredAccount(record);
					setShowKeySection(!record);
					if (record) {
						setPublicKeyPem(record.publicKey);
						setStatus(null);
					}
				}
			} catch (err) {
				console.error(err);
				if (!cancelled && authUsername === snap) { setStoredAccount(null); setShowKeySection(true); }
			}
		}
		loadStored();
		return () => { cancelled = true; };
	}, [authUsername]);

	/* Auto-mask revealed private key on window blur, or after 60s timeout */
	useEffect(() => {
		if (!privateKeyPem) return;
		const timer = window.setTimeout(() => {
			setPrivateKeyPem("");
			setCopyPrivateStatus("idle");
		}, 60000);

		const handleVisibility = () => {
			if (document.hidden) {
				setPrivateKeyPem("");
				setCopyPrivateStatus("idle");
			}
		};
		document.addEventListener("visibilitychange", handleVisibility);

		return () => {
			window.clearTimeout(timer);
			document.removeEventListener("visibilitychange", handleVisibility);
		};
	}, [privateKeyPem]);

	/* ─── Handlers ─── */

	function replaceR0Secret(next: Uint8Array | null) {
		if (r0Secret && r0Secret !== next) {
			r0Secret.fill(0);
		}
		setR0Secret(next);
	}

	async function handleLogin(e: React.FormEvent) {
		e.preventDefault();
		if (!canLogin) return;
		setLoginBusy(true);
		setError(null);
		setStatus(null);
		try {
			const { authSalt } = await getLoginParams(loginUsername);
			const authVerifier = await deriveAccountAuthVerifier(loginPass, authSalt);
			const result = await loginApi(loginUsername, authVerifier);
			if (result.hasMasterKeyPasskey) {
				const r0 = await deriveDeterministicR0(loginPass, result.r0Salt);
				replaceR0Secret(r0);
			} else {
				replaceR0Secret(null);
			}
			setAuthToken(result.token);
			setAuthUsername(result.user.username);
		} catch (err) {
			const msg = (err as Error).message || "로그인에 실패했습니다";
			setError(msg);
			toast.error(msg);
		} finally {
			setLoginBusy(false);
		}
	}

	async function handlePasskeyLogin() {
		if (!webauthnAvailable) {
			toast.error("현재 브라우저에서 패스키(WebAuthn)를 사용할 수 없습니다.");
			return;
		}
		setLoginBusy(true);
		setError(null);
		setStatus(null);
		try {
			const { challengeId, options } = await getWebAuthnLoginOptions();
			const assertion = await authenticateWithWebAuthn({
				challenge: options.challenge,
				rpId: options.rpId,
				allowCredentials: options.allowCredentials || [],
				timeout: options.timeout,
				userVerification: options.userVerification,
			});
			const result = await verifyWebAuthnLogin(
				challengeId,
				assertion.credentialId,
				assertion.clientDataJSON,
				assertion.authenticatorData,
				assertion.signature
			);
			setAuthToken(result.token);
			setAuthUsername(result.user.username);
			toast.success(`${result.user.username}님으로 로그인되었습니다`);
		} catch (err) {
			const msg = (err as Error).message || "패스키 로그인에 실패했습니다";
			setError(msg);
			toast.error(msg);
		} finally {
			setLoginBusy(false);
		}
	}

	async function handleSignup(e: React.FormEvent) {
		e.preventDefault();
		if (!canLogin) return;
		if (!USERNAME_REGEX.test(loginUsername)) {
			setError(USERNAME_RULE_MESSAGE);
			toast.error(USERNAME_RULE_MESSAGE);
			return;
		}
		const pwError = validatePasswordStrength(loginPass);
		if (pwError) {
			setError(pwError);
			toast.error(pwError);
			return;
		}
		setLoginBusy(true);
		setError(null);
		setStatus(null);
		try {
			const authSalt = generateRandomAuthSalt();
			const authVerifier = await deriveAccountAuthVerifier(loginPass, authSalt);
			await signup(loginUsername, authSalt, authVerifier);
			const result = await loginApi(loginUsername, authVerifier);
			setAuthToken(result.token);
			setAuthUsername(result.user.username);
		} catch (err) {
			const msg = (err as Error).message || "회원가입에 실패했습니다";
			setError(msg);
			toast.error(msg);
		} finally {
			setLoginBusy(false);
		}
	}

	function handleSignOut() {
		setAuthToken(null);
		setAuthUsername(null);
		replaceR0Secret(null);
		setPasskeys([]);
		setPrivateKeyPem("");
		setTabDirection("none");
		setLoginUsername("");
		setLoginPass("");
		setLoginPassConfirm("");
		setUsername("");
		setStoredAccount(null);
		setShowKeySection(true);
		setCopyPrivateStatus("idle");
		setContacts([]);
		setContactForm({ contactUsername: "", notes: "" });
		setContactError(null);
		forceCloseContactModal();
		setEncryptRecipientId("");
		setEncryptMode("file");
		setEncryptSmsg("");
		setEncryptMsg("");
		setEncryptPassword("");
		setEncryptFile(null);
		setIsFileDragActive(false);
		setEncryptStatus(null);
		setEncryptError(null);
		setEncryptedBlob(null);
		setEncryptStep(1);
		setDecryptMode("file");
		setDecryptPayloadInput("");
		setDecryptPayloadFile(null);
		setIsDecryptFileDragActive(false);
		setDecryptPassword("");
		setDecryptPrivateKeyInput("");
		setDecryptPrivateKeySource("security");
		setDecryptPeerPublicKey("");
		setDecryptDetected(null);
		setDecryptBusy(false);
		setDecryptStatus(null);
		setDecryptError(null);
		setDecryptedResult(null);
		setCopySecretStatus("idle");
		setDecryptStep(1);
		setTab("keys");
		setView("landing");
	}

	function handleTabChange(nextTab: Tab) {
		if (nextTab === tab) return;
		const prevIdx = TAB_INDEX[tab];
		const nextIdx = TAB_INDEX[nextTab];
		setTabDirection(nextIdx > prevIdx ? "right" : "left");
		setPressedTab(null);
		setPrivateKeyPem("");
		setCopyPrivateStatus("idle");
		setCopySecretStatus("idle");
		setCopyEncryptedStatus("idle");
		setTab(nextTab);
	}

	async function handleCopyPublicKey(value?: string) {
		if (!value) return;
		try {
			await navigator.clipboard.writeText(formatUsagKey(value));
			setCopyPublicStatus("copied");
			setTimeout(() => setCopyPublicStatus("idle"), 2000);
		} catch {
			setCopyPublicStatus("error");
			setTimeout(() => setCopyPublicStatus("idle"), 2000);
		}
	}

	async function handleCopyPrivateKey(value?: string) {
		if (!value) return;
		try {
			await navigator.clipboard.writeText(formatUsagKey(value));
			setCopyPrivateStatus("copied");
			setTimeout(() => setCopyPrivateStatus("idle"), 2000);
		} catch {
			setCopyPrivateStatus("error");
			setTimeout(() => setCopyPrivateStatus("idle"), 2000);
		}
	}

	async function handleCopySecretMessage(value?: string) {
		if (!value) return;
		try {
			await navigator.clipboard.writeText(value);
			setCopySecretStatus("copied");
			setTimeout(() => setCopySecretStatus("idle"), 2000);
		} catch {
			setCopySecretStatus("error");
			setTimeout(() => setCopySecretStatus("idle"), 2000);
		}
	}

	/* ─── Contact modal helpers ─── */

	function reopenContactModal() {
		if (closeModalTimer.current) { window.clearTimeout(closeModalTimer.current); closeModalTimer.current = null; }
		setContactModalClosing(false);
		setContactModalOpen(true);
	}

	function forceCloseContactModal() {
		if (closeModalTimer.current) { window.clearTimeout(closeModalTimer.current); closeModalTimer.current = null; }
		setContactModalClosing(false);
		setContactModalOpen(false);
		setContactModalMode("add");
		setEditingContactMeta(null);
		setContactForm({ contactUsername: "", notes: "" });
		setContactModalError(null);
	}

	function openAddContactModal() {
		reopenContactModal();
		setContactModalMode("add");
		setEditingContactMeta(null);
		setContactForm({ contactUsername: "", notes: "" });
		setContactModalError(null);
	}

	function openEditContactModal(contact: ContactRecord) {
		reopenContactModal();
		setContactModalMode("edit");
		setEditingContactMeta({ id: contact.id, username: contact.contactUsername });
		setContactForm({ contactUsername: contact.contactUsername, notes: contact.notes || "" });
		setContactModalError(null);
	}

	function closeContactModal() {
		if (contactModalClosing) return;
		if (closeModalTimer.current) window.clearTimeout(closeModalTimer.current);
		setContactModalClosing(true);
		closeModalTimer.current = window.setTimeout(() => { forceCloseContactModal(); closeModalTimer.current = null; }, 240);
	}

	async function handleContactSubmit(e: React.FormEvent) {
		e.preventDefault();
		if (!authToken) return;
		const trimmedUsername = contactForm.contactUsername.trim();
		if (!trimmedUsername) { toast.error("사용자 아이디는 필수입니다"); return; }
		if (!USERNAME_REGEX.test(trimmedUsername)) {
			toast.error(USERNAME_RULE_MESSAGE);
			return;
		}
		setContactBusy(true);
		setContactModalError(null);
		try {
			const payload: { contactUsername: string; notes?: string } = {
				contactUsername: trimmedUsername,
				notes: contactForm.notes.trim() || undefined
			};

			const saved = await createContact(payload as any, authToken);
			setContacts((prev) => {
				const withoutSaved = prev.filter((c) => c.id !== saved.id);
				const withoutOld = contactModalMode === "edit" && editingContactMeta && trimmedUsername !== editingContactMeta.username
					? withoutSaved.filter((c) => c.id !== editingContactMeta.id)
					: withoutSaved;
				return [saved, ...withoutOld];
			});
			if (contactModalMode === "edit" && editingContactMeta && trimmedUsername !== editingContactMeta.username) {
				try {
					await deleteContact(editingContactMeta.id, authToken);
				} catch (deleteErr) {
					if ((deleteErr as Error).message === "TOKEN_EXPIRED") { handleSignOut(); return; }
					console.error(deleteErr);
					toast.error((deleteErr as Error).message || "이전 연락처 삭제 실패");
				}
			}
			toast.success(contactModalMode === "edit" ? "연락처가 수정되었습니다" : "연락처가 추가되었습니다");
			closeContactModal();
		} catch (err) {
			if ((err as Error).message === "TOKEN_EXPIRED") { handleSignOut(); return; }
			toast.error((err as Error).message || "연락처 저장에 실패했습니다");
		} finally {
			setContactBusy(false);
		}
	}

	async function handleDeleteContact(id: string) {
		if (!authToken) return;
		if (!window.confirm("이 연락처를 삭제하시겠습니까?")) return;
		try {
			await deleteContact(id, authToken);
			setContacts((prev) => prev.filter((c) => c.id !== id));
			toast.success("연락처가 삭제되었습니다");
		} catch (err) {
			if ((err as Error).message === "TOKEN_EXPIRED") { handleSignOut(); return; }
			toast.error((err as Error).message || "연락처 삭제에 실패했습니다");
		}
	}

	/* ─── Zero-Knowledge Multi-Device Passkey (R0 + Ri -> MasterKey -> PrivateKey) & arg2st helpers ─── */

	const hasStoredPrivateKey = Boolean(
		storedAccount?.publicKey && (storedAccount?.hasPrivateKey || storedAccount?.encryptedPrivateKey?.cipherText)
	);

	function requestSecretModal(options: {
		title: string;
		description?: string;
		inputLabel?: string;
		inputPlaceholder?: string;
		inputOptional?: boolean;
		hideSecretInput?: boolean;
		confirmLabel?: string;
		danger?: boolean;
		extraInputLabel?: string;
		extraInputPlaceholder?: string;
		extraInputDefault?: string;
	}): Promise<{ secret: string; extra?: string } | null> {
		return new Promise((resolve) => {
			setPassphraseInput("");
			setShowMaskedPassword(false);
			setPassphraseExtraInput(options.extraInputDefault ?? "");
			setPassphrasePrompt({
				isOpen: true,
				title: options.title,
				description: options.description,
				inputLabel: options.inputLabel ?? "마스터키",
				inputPlaceholder: options.inputPlaceholder ?? "마스터키 입력...",
				inputOptional: options.inputOptional ?? false,
				hideSecretInput: options.hideSecretInput ?? false,
				confirmLabel: options.confirmLabel ?? "확인",
				danger: options.danger ?? false,
				extraInputLabel: options.extraInputLabel,
				extraInputPlaceholder: options.extraInputPlaceholder,
				resolve: (res) => {
					resolve(res);
				},
			});
		});
	}

	async function requestMasterKeyPassphraseCreation(
		title = "마스터키 설정"
	): Promise<string | null> {
		setIsGeneratingPassphrase(false);
		setPassphraseInput(generateRandomMasterKey(32));
		setPassphraseCopyStatus("idle");

		const res = await new Promise<{ secret: string; extra?: string } | null>((resolve) => {
			setPassphrasePrompt({
				isOpen: true,
				title,
				confirmLabel: "확인",
				isPassphraseCreation: true,
				resolve,
			});
		});

		return res?.secret ?? null;
	}

	function handleRegeneratePassphrase() {
		setPassphraseCopyStatus("idle");
		setPassphraseInput(generateRandomMasterKey(32));
	}

	async function handleCopyPassphrase() {
		if (!passphraseInput) return;
		try {
			await navigator.clipboard.writeText(passphraseInput);
			setPassphraseCopyStatus("copied");
			toast.success("마스터키가 복사되었습니다");
			setTimeout(() => setPassphraseCopyStatus("idle"), 2000);
		} catch {
			toast.error("복사에 실패했습니다");
		}
	}

	async function requestPassphrase(
		title = "마스터키 확인",
		description?: string
	): Promise<string | null> {
		const res = await requestSecretModal({
			title,
			description,
			inputLabel: "마스터키",
			inputPlaceholder: "마스터키 입력...",
		});
		return res?.secret ?? null;
	}

	async function requestAccountPassword(
		title = "계정 비밀번호 확인",
		description?: string,
		confirmLabel = "확인",
		danger = false
	): Promise<string | null> {
		const res = await requestSecretModal({
			title,
			description,
			inputLabel: "계정 비밀번호",
			inputPlaceholder: "계정 비밀번호 입력...",
			confirmLabel,
			danger,
		});
		return res?.secret ?? null;
	}

	async function ensureR0Secret(): Promise<Uint8Array> {
		if (r0Secret && r0Secret.length === 32) {
			return r0Secret;
		}
		if (!authToken || !authUsername) {
			throw new Error("로그인이 필요합니다.");
		}
		const pass = await requestAccountPassword("계정 비밀번호 확인");
		if (!pass) {
			throw new Error("계정 비밀번호가 입력되지 않았습니다.");
		}
		const { authSalt } = await getLoginParams(authUsername);
		const authVerifier = await deriveAccountAuthVerifier(pass, authSalt);
		const verifyRes = await verifyPassword(authToken, authVerifier);
		const derived = await deriveDeterministicR0(pass, verifyRes.r0Salt);
		replaceR0Secret(derived);
		return derived;
	}

	async function unlockMasterKeyWithPasskey(): Promise<{ masterKey: string; verificationToken: string }> {
		if (!authToken || !isAuthed) throw new Error("로그인이 필요합니다.");
		if (!webauthnAvailable) throw new Error("이 기기 또는 브라우저에서 패스키를 사용할 수 없습니다.");

		const r0 = await ensureR0Secret();
		setWebauthnAuthBusy(true);
		try {
			const optionsResp = await getWebAuthnAuthenticateOptions(authToken);
			const options = optionsResp.options;
			const assertion = await authenticateWithWebAuthn({
				challenge: options.challenge,
				allowCredentials: options.allowCredentials || [],
				timeout: options.timeout,
				userVerification: options.userVerification,
				prfInput: r0,
			});
			const verifyRes = await verifyWebAuthnAuthentication(
				authToken,
				optionsResp.challengeId,
				assertion.credentialId,
				assertion.clientDataJSON,
				assertion.authenticatorData,
				assertion.signature
			);
			if (!verifyRes.encryptedMasterKey) {
				throw new Error("해당 패스키의 인증 정보가 없습니다. 마스터키로 직접 인증하거나 패스키를 다시 등록해주세요.");
			}
			const masterKey = await decryptMasterKeyWithPasskey(
				verifyRes.encryptedMasterKey,
				r0,
				assertion.prfOutput
			);
			return { masterKey, verificationToken: verifyRes.token };
		} finally {
			setWebauthnAuthBusy(false);
		}
	}

	async function authenticateAndVerifyExistingMasterKey(
		mode: "auto" | "passkey" | "masterkey" = "auto",
		promptTitle = "마스터키 입력",
		promptDescription?: string
	): Promise<{ masterKey: string; decryptedPem: string } | null> {
		if (!authToken || !isAuthed) throw new Error("로그인이 필요합니다");
		if (!hasStoredPrivateKey) {
			throw new Error("저장된 개인키가 없습니다.");
		}

		const hasUsablePasskey = webauthnAvailable && passkeys.some((p) => p.hasMasterKey);
		const usePasskey = mode === "passkey" || (mode === "auto" && hasUsablePasskey);

		let masterKey: string;
		let verificationToken: string | undefined;

		if (usePasskey) {
			const unlocked = await unlockMasterKeyWithPasskey();
			masterKey = unlocked.masterKey;
			verificationToken = unlocked.verificationToken;
		} else {
			const pass = await requestPassphrase(promptTitle, promptDescription);
			if (!pass) return null;
			masterKey = pass;
		}

		const vault = await getMyPrivateKeyVault(authToken, verificationToken);

		try {
			const decryptedPem = await decryptStoredPrivateKeyClient(
				vault.encryptedPrivateKey,
				vault.kdf,
				{ passphrase: masterKey }
			);
			return { masterKey, decryptedPem };
		} catch (err) {
			console.error("Local decryption failed:", err);
			throw new Error("마스터키가 일치하지 않거나 저장된 키 데이터가 손상되었습니다.");
		}
	}

	async function obtainProtectionSecretForSave(
		title = "마스터키 설정",
		authMode: "auto" | "passkey" | "masterkey" = "auto"
	): Promise<KeyProtectionSecret | null> {
		if (!hasStoredPrivateKey) {
			const pass = await requestMasterKeyPassphraseCreation(title);
			if (!pass) return null;
			return { passphrase: pass };
		}

		const verified = await authenticateAndVerifyExistingMasterKey(
			authMode,
			"기존 마스터키 인증",
			"키를 재생성하려면 기존 마스터키를 입력하세요."
		);
		if (!verified) return null;
		return { passphrase: verified.masterKey };
	}

	async function unlockStoredPrivateKey(mode: "auto" | "passkey" | "masterkey" = "auto"): Promise<string> {
		const verified = await authenticateAndVerifyExistingMasterKey(mode, "마스터키 입력");
		if (!verified) throw new Error("마스터키가 입력되지 않았습니다.");
		setPrivateKeyPem(verified.decryptedPem);
		return verified.decryptedPem;
	}

	async function handleAddPasskey() {
		if (!authToken || !isAuthed) return;
		if (!webauthnAvailable) {
			toast.error("현재 브라우저에서 패스키(WebAuthn)를 사용할 수 없습니다.");
			return;
		}
		try {
			const defaultName = `패스키 ${passkeys.length + 1}`;
			const modalRes = await requestSecretModal(
				hasStoredPrivateKey
					? {
							title: "패스키 추가",
							description: "마스터키를 함께 입력하면 로그인뿐만 아니라 개인키 잠금 해제에도 사용할 수 있습니다. 비워두면 로그인 전용 패스키로 등록됩니다.",
							extraInputLabel: "패스키 이름",
							extraInputPlaceholder: "예: MacBook, iPhone, YubiKey...",
							extraInputDefault: defaultName,
							inputLabel: "마스터키 (선택)",
							inputPlaceholder: "개인키 잠금 해제도 연동하려면 마스터키 입력...",
							inputOptional: true,
							confirmLabel: "패스키 등록",
						}
					: {
							title: "로그인용 패스키 추가",
							description: "아이디·비밀번호 없이 계정 로그인에 사용할 패스키를 등록합니다. 나중에 키를 생성한 뒤 개인키 잠금 해제용 패스키를 추가로 등록할 수 있습니다.",
							extraInputLabel: "패스키 이름",
							extraInputPlaceholder: "예: MacBook, iPhone, YubiKey...",
							extraInputDefault: defaultName,
							hideSecretInput: true,
							confirmLabel: "패스키 등록",
						}
			);
			if (!modalRes) return;

			const masterKey = modalRes.secret.trim();
			const passkeyName = (modalRes.extra || "").trim() || defaultName;
			const bindMasterKey = Boolean(hasStoredPrivateKey && masterKey);

			setPasskeysBusy(true);
			setWebauthnAuthBusy(true);

			if (bindMasterKey) {
				// 입력한 마스터키가 저장된 개인키와 일치하는지 먼저 검증
				const vault = await getMyPrivateKeyVault(authToken);
				try {
					await decryptStoredPrivateKeyClient(
						vault.encryptedPrivateKey,
						vault.kdf,
						{ passphrase: masterKey }
					);
				} catch {
					throw new Error("마스터키가 일치하지 않습니다.");
				}
			}

			let r0: Uint8Array | undefined;
			if (bindMasterKey) {
				r0 = await ensureR0Secret();
			}

			const optionsResp = await getWebAuthnRegisterOptions(authToken);
			const registration = await registerWebAuthnCredential({
				challenge: optionsResp.options.challenge,
				rp: optionsResp.options.rp,
				user: optionsResp.options.user,
				pubKeyCredParams: optionsResp.options.pubKeyCredParams,
				excludeCredentials: optionsResp.options.excludeCredentials,
				timeout: optionsResp.options.timeout,
				attestation: optionsResp.options.attestation,
				authenticatorSelection: optionsResp.options.authenticatorSelection,
				prfInput: r0,
			});

			if (!bindMasterKey) {
				// 로그인 전용 패스키 등록 (PRF 미사용)
				await verifyWebAuthnRegistration(
					authToken,
					optionsResp.challengeId,
					registration.credentialId,
					registration.publicKey,
					registration.counter,
					registration.clientDataJSON,
					registration.transports,
					passkeyName
				);
			} else {
				let prfOutput = registration.prfOutput;

				if (!prfOutput && registration.prfEnabled) {
					// 일부 플랫폼 인증기는 create() 시점에 prf.enabled만 반환하고 get() 시점에 결정적난수값i를 반환함
					await verifyWebAuthnRegistration(
						authToken,
						optionsResp.challengeId,
						registration.credentialId,
						registration.publicKey,
						registration.counter,
						registration.clientDataJSON,
						registration.transports,
						passkeyName
					);
					try {
						const authOpts = await getWebAuthnAuthenticateOptions(authToken, registration.credentialId);
						const assertion = await authenticateWithWebAuthn({
							challenge: authOpts.options.challenge,
							allowCredentials: authOpts.options.allowCredentials || [],
							timeout: authOpts.options.timeout,
							userVerification: authOpts.options.userVerification,
							prfInput: r0,
						});
						await verifyWebAuthnAuthentication(
							authToken,
							authOpts.challengeId,
							assertion.credentialId,
							assertion.clientDataJSON,
							assertion.authenticatorData,
							assertion.signature
						);
						prfOutput = assertion.prfOutput;
						const wrappedMasterKey = await encryptMasterKeyWithPasskey(
							masterKey,
							r0!,
							prfOutput
						);
						await updateWebAuthnCredentialMasterKey(authToken, registration.credentialId, wrappedMasterKey);
					} catch (innerErr) {
						// PRF 평가 실패 또는 취소 시 불완전한 패스키 즉시 롤백 삭제
						await deleteWebAuthnCredential(authToken, registration.credentialId).catch(() => {});
						throw innerErr;
					}
				} else {
					const wrappedMasterKey = await encryptMasterKeyWithPasskey(
						masterKey,
						r0!,
						prfOutput
					);
					await verifyWebAuthnRegistration(
						authToken,
						optionsResp.challengeId,
						registration.credentialId,
						registration.publicKey,
						registration.counter,
						registration.clientDataJSON,
						registration.transports,
						passkeyName,
						wrappedMasterKey
					);
				}
			}

			await refreshPasskeys(authToken);
			toast.success(`'${passkeyName}' 패스키가 등록되었습니다`);
		} catch (err) {
			if ((err as Error).message === "TOKEN_EXPIRED") {
				handleSignOut();
				toast.error("세션이 만료되었습니다. 다시 로그인해주세요.");
				return;
			}
			console.error(err);
			toast.error((err as Error).message || "패스키 등록에 실패했습니다");
		} finally {
			setPasskeysBusy(false);
			setWebauthnAuthBusy(false);
		}
	}

	async function handleDeletePasskey(credentialId: string, name: string) {
		if (!authToken) return;
		if (!window.confirm(`'${name}' 패스키를 삭제하시겠습니까?`)) return;
		setPasskeysBusy(true);
		try {
			await deleteWebAuthnCredential(authToken, credentialId);
			await refreshPasskeys(authToken);
			toast.success("패스키가 삭제되었습니다");
		} catch (err) {
			if ((err as Error).message === "TOKEN_EXPIRED") {
				handleSignOut();
				toast.error("세션이 만료되었습니다. 다시 로그인해주세요.");
				return;
			}
			console.error(err);
			toast.error((err as Error).message || "패스키 삭제에 실패했습니다");
		} finally {
			setPasskeysBusy(false);
		}
	}

	async function handleDeleteAccount() {
		if (!authToken || !authUsername) return;
		const password = await requestAccountPassword(
			"계정 탈퇴",
			"계정을 탈퇴하면 모든 데이터가 즉시 영구 삭제되며 복구할 수 없습니다.",
			"계정 탈퇴",
			true
		);
		if (!password) return;
		setBusy(true);
		try {
			const { authSalt } = await getLoginParams(authUsername);
			const authVerifier = await deriveAccountAuthVerifier(password, authSalt);
			await deleteAccount(authToken, authVerifier);
			handleSignOut();
			toast.success("계정 탈퇴가 완료되었습니다");
		} catch (err) {
			console.error(err);
			toast.error((err as Error).message || "계정 탈퇴에 실패했습니다");
		} finally {
			setBusy(false);
		}
	}

	/* ─── Key generation ─── */

	function toastApiError(err: unknown, fallback: string) {
		const msg = (err as Error)?.message || fallback;
		if (msg === "TOKEN_EXPIRED") {
			handleSignOut();
			toast.error("세션이 만료되었습니다. 다시 로그인해주세요.");
			return;
		}
		toast.error(msg);
	}

	async function handleGenerateKeys(): Promise<boolean> {
		setError(null);
		setBusy(true);
		try {
			const targetUsername = username || authUsername || "";
			if (!targetUsername) throw new Error("사용자 정보를 찾을 수 없습니다.");
			const secret = await obtainProtectionSecretForSave("마스터키 설정");
			if (!secret) return false;

			const { publicKey, privateKey } = await generateKeyPair();
			const payload = await buildAccountPayload(targetUsername, publicKey, privateKey, secret, undefined);
			const result = await saveAccount(payload, authToken ?? undefined);
			const record: AccountRecord = {
				id: result.id,
				username: targetUsername,
				publicKey,
				hasPrivateKey: true,
				createdAt: result.createdAt,
			};
			setStoredAccount(record);
			setPublicKeyPem(publicKey);
			setPrivateKeyPem("");
			setCopyPrivateStatus("idle");
			setShowKeySection(false);
			toast.success("키 쌍이 안전하게 저장되었습니다");
			return true;
		} catch (err) {
			console.error(err);
			toastApiError(err, "키 쌍 생성에 실패했습니다");
			return false;
		} finally {
			setBusy(false);
		}
	}

	async function handleSaveManualKeys(
		pubInput: string,
		priInput: string,
		authMode: "auto" | "passkey" | "masterkey" = "auto"
	): Promise<boolean> {
		setError(null);
		setBusy(true);
		try {
			const targetUsername = username || authUsername || "";
			if (!targetUsername) throw new Error("사용자 정보를 찾을 수 없습니다.");

			const val = await validateKeyPair(pubInput, priInput);
			if (!val.valid || !val.cleanPublicKey || !val.cleanPrivateKey) {
				throw new Error(val.error || "유효하지 않은 키 쌍입니다.");
			}

			const secret = await obtainProtectionSecretForSave("마스터키 설정", authMode);
			if (!secret) return false;

			const payload = await buildAccountPayload(
				targetUsername,
				val.cleanPublicKey,
				val.cleanPrivateKey,
				secret,
				undefined
			);
			const result = await saveAccount(payload, authToken ?? undefined);
			const record: AccountRecord = {
				id: result.id,
				username: targetUsername,
				publicKey: val.cleanPublicKey,
				hasPrivateKey: true,
				createdAt: result.createdAt,
			};
			setStoredAccount(record);
			setPublicKeyPem(val.cleanPublicKey);
			setPrivateKeyPem("");
			setCopyPrivateStatus("idle");
			setShowKeySection(false);
			toast.success("키 쌍이 안전하게 저장되었습니다");
			return true;
		} catch (err) {
			console.error(err);
			toastApiError(err, "키 등록에 실패했습니다");
			return false;
		} finally {
			setBusy(false);
		}
	}

	async function handleUpload() {
		if (!canUpload) return;
		setBusy(true);
		setError(null);
		try {
			const secret = await obtainProtectionSecretForSave("마스터키 설정");
			if (!secret) return;

			const payload = await buildAccountPayload(username, publicKeyPem, privateKeyPem, secret, undefined);
			const result = await saveAccount(payload, authToken ?? undefined);
			const record: AccountRecord = {
				id: result.id,
				username,
				publicKey: publicKeyPem,
				hasPrivateKey: true,
				createdAt: result.createdAt,
			};
			setStoredAccount(record);
			toast.success("키가 안전하게 저장되었습니다");
			setShowKeySection(false);
			setPrivateKeyPem("");
			setCopyPrivateStatus("idle");
		} catch (err) {
			console.error(err);
			toastApiError(err, "업로드에 실패했습니다");
		} finally {
			setBusy(false);
		}
	}

	async function handleRegenerate() {
		setBusy(true);
		setError(null);
		try {
			const targetUsername = username || authUsername || "";
			const secret = await obtainProtectionSecretForSave("마스터키 설정");
			if (!secret) return;

			const { publicKey, privateKey } = await generateKeyPair();
			const payload = await buildAccountPayload(targetUsername, publicKey, privateKey, secret, undefined);
			const result = await saveAccount(payload, authToken ?? undefined);
			const record: AccountRecord = {
				id: result.id,
				username: targetUsername,
				publicKey,
				hasPrivateKey: true,
				createdAt: result.createdAt,
			};
			setStoredAccount(record);
			setPublicKeyPem(publicKey);
			setPrivateKeyPem("");
			setCopyPrivateStatus("idle");
			setShowKeySection(false);
			toast.success("키가 새로 생성되어 안전하게 저장되었습니다");
		} catch (err) {
			console.error(err);
			toastApiError(err, "키 재생성에 실패했습니다");
		} finally {
			setBusy(false);
		}
	}

	/* ─── WebAuthn / MasterKey Unlock ─── */

	async function handleWebAuthnAuthenticate() {
		setBusy(true);
		try {
			await unlockStoredPrivateKey("passkey");
			toast.success("패스키 인증 완료");
		} catch (err) {
			toastApiError(err, "패스키 인증 실패");
		} finally {
			setBusy(false);
		}
	}

	async function handleMasterKeyAuthenticate() {
		setBusy(true);
		try {
			await unlockStoredPrivateKey("masterkey");
			toast.success("마스터키 인증 완료");
		} catch (err) {
			toastApiError(err, "마스터키 인증 실패");
		} finally {
			setBusy(false);
		}
	}

	async function handleEncryptSignWithKeyToggle(checked: boolean) {
		if (!checked) {
			setEncryptSignWithKey(false);
			setPrivateKeyPem("");
			return;
		}

		if (privateKeyPem) {
			setEncryptSignWithKey(true);
			return;
		}

		try {
			await unlockStoredPrivateKey();
			setEncryptSignWithKey(true);
			toast.success("개인키 서명 인증이 완료되었습니다");
		} catch (err) {
			toastApiError(err, "개인키 잠금 해제 실패");
			setEncryptSignWithKey(false);
		}
	}

	/* ─── Encrypt helpers ─── */

	function resetEncryptionForm() {
		setEncryptMode("file");
		setEncryptSmsg("");
		setEncryptMsg("");
		setEncryptPassword("");
		applySelectedEncryptFile(null);
		setIsFileDragActive(false);
		setEncryptedBlob(null);
		setCopyEncryptedStatus("idle");
		setEncryptStep(1);
		setEncryptStatus(null);
		setEncryptError(null);
		setEncryptEncAlgo("gcm1");
		setEncryptRecipientId("");
		setEncryptSignWithKey(false);
		setPrivateKeyPem("");
	}

	function handleEncryptionModeChange(mode: "text" | "file") {
		if (mode === encryptMode) return;
		setEncryptMode(mode);
		if (mode === "text") { applySelectedEncryptFile(null); setIsFileDragActive(false); }
		else setEncryptSmsg("");
		setEncryptStatus(null);
		setEncryptError(null);
		setEncryptedBlob(null);
	}

	function applySelectedEncryptFile(file: File | null) {
		setEncryptFile(file);
		setEncryptStatus(null);
		setEncryptError(null);
		setEncryptedBlob(null);
	}

	function handleFileDragEnter(e: React.DragEvent<HTMLDivElement>) { e.preventDefault(); if (!encryptBusy) setIsFileDragActive(true); }
	function handleFileDragOver(e: React.DragEvent<HTMLDivElement>) { e.preventDefault(); if (!encryptBusy) { e.dataTransfer.dropEffect = "copy"; if (!isFileDragActive) setIsFileDragActive(true); } }
	function handleFileDragLeave(e: React.DragEvent<HTMLDivElement>) {
		e.preventDefault();
		const next = e.relatedTarget as Node | null;
		if (next && e.currentTarget.contains(next)) return;
		setIsFileDragActive(false);
	}
	function handleFileDrop(e: React.DragEvent<HTMLDivElement>) {
		e.preventDefault(); setIsFileDragActive(false);
		if (encryptBusy) return;
		const f = e.dataTransfer.files?.[0];
		if (f) applySelectedEncryptFile(f);
	}
	function handleEncryptFileChange(e: React.ChangeEvent<HTMLInputElement>) {
		const f = e.target.files?.[0] ?? null;
		applySelectedEncryptFile(f);
		setIsFileDragActive(false);
		e.target.value = "";
	}

	/* ─── Decrypt helpers ─── */

	function handleDecryptDragEnter(e: React.DragEvent<HTMLDivElement>) { e.preventDefault(); if (!decryptBusy) setIsDecryptFileDragActive(true); }
	function handleDecryptDragOver(e: React.DragEvent<HTMLDivElement>) { e.preventDefault(); if (!decryptBusy) { e.dataTransfer.dropEffect = "copy"; if (!isDecryptFileDragActive) setIsDecryptFileDragActive(true); } }
	function handleDecryptDragLeave(e: React.DragEvent<HTMLDivElement>) {
		e.preventDefault();
		const next = e.relatedTarget as Node | null;
		if (next && e.currentTarget.contains(next)) return;
		setIsDecryptFileDragActive(false);
	}

	async function tryAutoDetect(data: Uint8Array) {
		try {
			const info = detectAuthMode(data);
			setDecryptDetected(info);
			setDecryptError(null);
		} catch { setDecryptDetected(null); }
	}

	function handleDecryptFileDrop(e: React.DragEvent<HTMLDivElement>) {
		e.preventDefault(); setIsDecryptFileDragActive(false);
		if (decryptBusy) return;
		const f = e.dataTransfer.files?.[0];
		if (f) {
			setDecryptMode("file");
			setDecryptPayloadFile(f);
			setDecryptPayloadInput("");
			setDecryptStatus(null); setDecryptError(null); setDecryptedResult(null);
			f.arrayBuffer().then((buf) => tryAutoDetect(new Uint8Array(buf)));
		}
	}

	function handleDecryptFileChange(e: React.ChangeEvent<HTMLInputElement>) {
		const f = e.target.files?.[0] ?? null;
		setDecryptMode("file");
		setDecryptPayloadFile(f);
		setDecryptPayloadInput("");
		setDecryptStatus(null); setDecryptError(null); setDecryptedResult(null);
		setIsDecryptFileDragActive(false);
		e.target.value = "";
		if (f) f.arrayBuffer().then((buf) => tryAutoDetect(new Uint8Array(buf)));
		else setDecryptDetected(null);
	}

	function handleDecryptModeChange(mode: "file" | "text") {
		if (mode === decryptMode) return;
		setDecryptMode(mode);
		if (mode === "file") {
			setDecryptPayloadInput("");
			setDecryptError(null);
		} else {
			setDecryptPayloadFile(null);
			setDecryptDetected(null);
			setDecryptError(null);
		}
	}

	function resetDecryptForm() {
		setDecryptMode("file");
		setDecryptPayloadInput("");
		setDecryptPayloadFile(null);
		setIsDecryptFileDragActive(false);
		setDecryptPassword("");
		setDecryptPrivateKeyInput("");
		setDecryptPrivateKeySource("security");
		setDecryptPeerPublicKey("");
		setDecryptPeerKeySource("contact");
		setDecryptSelectedContactId("");
		setDecryptDetected(null);
		setDecryptStatus(null);
		setDecryptError(null);
		setDecryptedResult(null);
		setCopySecretStatus("idle");
		setDecryptStep(1);
		setPrivateKeyPem("");
	}

	async function resolvePrivateKeyB64(): Promise<string> {
		const manual = cleanBase64Key(decryptPrivateKeyInput);
		if (manual) return manual;
		if (privateKeyPem) return privateKeyPem;
		if (hasStoredPrivateKey) {
			return await unlockStoredPrivateKey();
		}
		throw new Error("사용 가능한 개인키가 없습니다.");
	}

	async function resolveSigningPrivateKeyB64(): Promise<string> {
		if (privateKeyPem) return privateKeyPem;
		if (hasStoredPrivateKey) {
			return await unlockStoredPrivateKey();
		}
		throw new Error("서명에 사용할 개인키를 찾을 수 없습니다.");
	}

	async function loadOpsecData(): Promise<Uint8Array> {
		if (decryptMode === "file") {
			if (!decryptPayloadFile) throw new Error("암호화된 파일을 업로드하세요");
			return new Uint8Array(await decryptPayloadFile.arrayBuffer());
		}
		const raw = decryptPayloadInput.trim();
		if (!raw) throw new Error("암호문 텍스트를 붙여넣으세요");
		try {
			return base64ToU8(cleanBase64Key(raw));
		} catch {
			throw new Error("올바르지 않은 암호문 형식입니다");
		}
	}

	/* ─── Encrypt submit ─── */

	async function handleEncryptSubmit() {
		setEncryptStatus(null);
		setEncryptError(null);
		setEncryptedBlob(null);

		if (encryptAuthMode === "password") {
			if (!encryptPassword) { toast.error("비밀번호를 입력하세요"); return; }
		} else {
			if (!contacts.find((c) => c.id === encryptRecipientId)) { toast.error("수신자를 선택하세요"); return; }
		}
		if (encryptMode === "text") {
			if (!encryptSmsg) { toast.error("암호화할 메시지를 입력하세요"); return; }
		} else {
			if (!encryptFile) { toast.error("암호화할 파일을 선택하세요"); return; }
		}

		try {
			setEncryptBusy(true);
			const files = encryptMode === "file" && encryptFile ? [encryptFile] : undefined;
			let result: Uint8Array;
			if (encryptAuthMode === "password") {
				result = await encryptOpsec({
					mode: "password", kdfMethod: "arg2st", password: encryptPassword,
					encAlgo: encryptEncAlgo, smsg: encryptSmsg || undefined, msg: encryptMsg || undefined, files,
				});
			} else {
				const recipient = contacts.find((c) => c.id === encryptRecipientId)!;
				let myPrivateKey: string | undefined;
				if (encryptSignWithKey) {
					myPrivateKey = await resolveSigningPrivateKeyB64();
				}
				result = await encryptOpsec({
					mode: "publickey", asymAlgo: "pqc1", peerPublicKey: recipient.publicKey,
					myPrivateKey, encAlgo: encryptEncAlgo, smsg: encryptSmsg || undefined, msg: encryptMsg || undefined, files,
				});
			}
			setEncryptedBlob(result);
			setPrivateKeyPem("");
			toast.success(encryptMode === "text"
				? `암호화 완료 (${result.length} bytes)`
				: `파일 암호화 완료 (${formatBytes(result.length)})`
			);
		} catch (err) {
			console.error(err);
			toastApiError(err, "암호화에 실패했습니다");
			setEncryptedBlob(null);
		} finally {
			setEncryptBusy(false);
		}
	}

	function handleDownloadEncryptedBlob() {
		if (!encryptedBlob || !encryptedFileName) return;
		triggerEncryptedBlobDownload(encryptedBlob, encryptedFileName);
	}

	async function handleCopyEncryptedBase64() {
		if (!encryptedBlob) return;
		try {
			const encoded = encode64WithSplit(encryptedBlob, "#", 80, 10);
			await navigator.clipboard.writeText(encoded);
			setCopyEncryptedStatus("copied");
			toast.success("암호화된 텍스트가 복사되었습니다");
			setTimeout(() => setCopyEncryptedStatus("idle"), 2000);
		} catch (err) {
			console.error(err);
			setCopyEncryptedStatus("error");
			toast.error("복사에 실패했습니다");
			setTimeout(() => setCopyEncryptedStatus("idle"), 2000);
		}
	}

	/* ─── Decrypt submit ─── */

	async function handleDecryptSubmit() {
		setDecryptStatus(null);
		setDecryptError(null);
		setDecryptedResult(null);
		try {
			setDecryptBusy(true);
			const dataU8 = await loadOpsecData();
			const info = decryptDetected ?? detectAuthMode(dataU8);
			setDecryptDetected(info);
			let result: DecryptResult;
			if (info.mode === "password") {
				if (!decryptPassword) throw new Error("비밀번호를 입력하세요");
				result = await decryptOpsecPw(dataU8, decryptPassword);
			} else {
				const priB64 = await resolvePrivateKeyB64();

				let finalPeerPub = cleanBase64Key(decryptPeerPublicKey);
				if (decryptPeerKeySource === "contact" && decryptSelectedContactId) {
					const contact = contacts.find((c) => c.id === decryptSelectedContactId);
					if (contact?.publicKey) {
						finalPeerPub = cleanBase64Key(contact.publicKey);
					}
				}
				const peerPub = finalPeerPub || undefined;

				const myPub = storedAccount?.publicKey || publicKeyPem || "";
				result = await decryptOpsecPub(dataU8, priB64, peerPub, myPub.trim() || undefined);
			}
			setDecryptedResult(result);
			setPrivateKeyPem("");
			if (result.verified === true) {
				toast.success("복호화 완료 (서명 검증 성공)");
			} else if (result.verified === false) {
				toast.warning("복호화 완료 (서명 검증 실패)");
			} else {
				toast.success("복호화 완료");
			}
		} catch (err) {
			console.error(err);
			toastApiError(err, "복호화에 실패했습니다");
			setDecryptedResult(null);
		} finally {
			setDecryptBusy(false);
		}
	}

	function handleDownloadDecryptedFile(name: string, data: Uint8Array) {
		const blob = new Blob([data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer], { type: "application/octet-stream" });
		const url = URL.createObjectURL(blob);
		const link = document.createElement("a");
		link.href = url;
		link.download = name;
		link.click();
		URL.revokeObjectURL(url);
	}

	async function handleDecryptAdvanceToStep2() {
		try {
			const data = await loadOpsecData();
			const info = detectAuthMode(data);
			setDecryptDetected(info);
			setDecryptStep(2);
		} catch (err) {
			toast.error((err as Error).message || "데이터를 분석할 수 없습니다");
		}
	}

	/* ─── Render: Landing / Auth ─── */

	if (!isAuthed) {
		if (view === "login") {
			return (
				<>
					<Toaster theme={resolvedDark ? "dark" : "light"} hasNav={false} />
					<div className="auth-page" key="login">
						<div className="auth-card view-animate">
							<h1 className="auth-title">로그인</h1>
							<form className="auth-form" onSubmit={handleLogin}>
								<div className="form-group">
									<label className="form-label">아이디</label>
									<input type="text" value={loginUsername} onChange={(e) => setLoginUsername(e.target.value)} placeholder="아이디 입력" autoComplete="username" />
								</div>
								<div className="form-group">
									<label className="form-label">비밀번호</label>
									<input type="password" value={loginPass} onChange={(e) => setLoginPass(e.target.value)} placeholder="비밀번호 입력" autoComplete="current-password" />
								</div>
								<button type="submit" className="btn btn-primary btn-full" disabled={!canLogin || loginBusy}>
									{loginBusy ? "로그인 중..." : "로그인"}
								</button>
							</form>
							{webauthnAvailable && (
								<div style={{ marginTop: 12 }}>
									<button
										type="button"
										className="btn btn-secondary btn-full"
										onClick={handlePasskeyLogin}
										disabled={loginBusy}
									>
										🔐 패스키로 로그인
									</button>
								</div>
							)}
							<p className="auth-hint">
								<button onClick={() => { setView("landing"); setError(null); }}>← 돌아가기</button>
							</p>
						</div>
					</div>
				</>
			);
		}

		if (view === "signup") {
			return (
				<>
					<Toaster theme={resolvedDark ? "dark" : "light"} hasNav={false} />
					<div className="auth-page" key="signup">
						<div className="auth-card view-animate">
							<h1 className="auth-title">회원가입</h1>
							<form className="auth-form" onSubmit={handleSignup}>
								<div className="form-group">
									<label className="form-label">아이디</label>
									<input type="text" value={loginUsername} onChange={(e) => setLoginUsername(e.target.value)} placeholder="아이디 입력" autoComplete="username" />
									<span className="form-hint">2~16자의 영문·숫자만 사용 가능</span>
								</div>
								<div className="form-group">
									<label className="form-label">비밀번호</label>
									<input type="password" value={loginPass} onChange={(e) => setLoginPass(e.target.value)} placeholder="비밀번호 입력" autoComplete="new-password" />
									<span className="form-hint">영문 대·소문자, 숫자, 특수문자를 포함해 10자 이상 입력하세요</span>
								</div>
								<div className="form-group">
									<label className="form-label">비밀번호 확인</label>
									<input type="password" value={loginPassConfirm} onChange={(e) => setLoginPassConfirm(e.target.value)} placeholder="비밀번호 다시 입력" autoComplete="new-password" />
								</div>
								<button type="submit" className="btn btn-primary btn-full" disabled={!canLogin || loginBusy}>
									{loginBusy ? "처리 중..." : "가입하기"}
								</button>
							</form>
							<p className="auth-hint">
								<button onClick={() => { setView("landing"); setError(null); }}>← 돌아가기</button>
							</p>
						</div>
					</div>
				</>
			);
		}

		/* Landing */
		return (
			<>
				<Toaster theme={resolvedDark ? "dark" : "light"} hasNav={false} />
				<div className="landing" key="landing">
					<div className="view-animate">
						<h1 className="brand">
							Yet<br />Another<br />Security
						</h1>
					</div>
					<div className="landing-buttons view-animate">
						<button className="btn btn-primary btn-full" onClick={() => { setView("login"); setError(null); setLoginUsername(""); setLoginPass(""); }}>
							로그인
						</button>
						<button className="btn btn-secondary btn-full" onClick={() => { setView("signup"); setError(null); setLoginUsername(""); setLoginPass(""); setLoginPassConfirm(""); }}>
							회원가입
						</button>
					</div>
				</div>
			</>
		);
	}

	/* ─── Render: Main App ─── */

	function renderStepDots(total: number, current: number) {
		return (
			<div className="step-dots">
				{Array.from({ length: total }, (_, i) => (
					<div key={i} className={`step-dot ${i + 1 === current ? "active" : i + 1 < current ? "done" : ""}`} />
				))}
			</div>
		);
	}

	/* ─── Contacts tab ─── */

	function renderContactsTab() {
		return (
			<>
				<div className="section-header">
					<h2 className="section-title">주소록</h2>
					<button className="btn btn-secondary btn-sm" onClick={openAddContactModal}>+ 추가</button>
				</div>
				<p className="section-desc">상대방의 공개키를 관리하여 안전하게 암호화된 메시지를 주고받으세요.</p>

				{contactsLoading ? (
					<p className="text-hint text-center mt-4">불러오는 중...</p>
				) : contacts.length === 0 ? (
					<div className="empty-state">
						<p>저장된 연락처가 없습니다</p>
						<p className="text-hint">연락처를 추가하면 공개키 암호화를 시작할 수 있어요.</p>
					</div>
				) : (
					<div className="contact-list">
						{contacts.map((c) => (
							<div key={c.id} className="contact-row">
								<div className="contact-info">
									<div className="contact-name-row">
										<span className="contact-name">{c.contactUsername}</span>
									</div>
									{c.notes && (
										<div className="contact-meta-row">
											<span className="contact-note">{c.notes}</span>
										</div>
									)}
								</div>
								<div className="contact-btns">
									<span className="contact-pk-preview" style={{ marginRight: "12px", opacity: 0.6 }}>
										{truncateKey(c.publicKey)}
									</span>
									<button className={`btn btn-secondary btn-sm ${copyPublicStatus === "copied" ? "copy-feedback" : ""}`} onClick={() => handleCopyPublicKey(c.publicKey)}>
										{copyPublicStatus === "copied" ? "✓ 복사됨" : "복사"}
									</button>
									<button className="btn btn-ghost btn-sm" onClick={() => openEditContactModal(c)}>수정</button>
									<button className="btn btn-ghost btn-sm btn-danger" onClick={() => handleDeleteContact(c.id)}>삭제</button>
								</div>
							</div>
						))}
					</div>
				)}
			</>
		);
	}

	/* ─── Keys tab ─── */

	async function handleRevealPrivateKey() {
		try {
			setBusy(true);
			setError(null);
			await unlockStoredPrivateKey("passkey");
			toast.success("패스키 인증 완료");
		} catch (err) {
			toastApiError(err, "패스키 인증에 실패했습니다");
		} finally {
			setBusy(false);
		}
	}

	async function handleRevealPrivateKeyWithMasterKey() {
		try {
			setBusy(true);
			setError(null);
			await unlockStoredPrivateKey("masterkey");
			toast.success("마스터키 인증 완료");
		} catch (err) {
			toastApiError(err, "마스터키 인증에 실패했습니다");
		} finally {
			setBusy(false);
		}
	}

	function renderKeysTab() {
		return (
			<KeysTab
				storedAccount={storedAccount}
				showKeySection={showKeySection}
				copyPublicStatus={copyPublicStatus}
				copyPrivateStatus={copyPrivateStatus}
				keyGenStep={keyGenStep}
				publicKeyPem={publicKeyPem}
				privateKeyPem={privateKeyPem}
				canUpload={canUpload}
				busy={busy}
				onGenerateKeys={handleGenerateKeys}
				onSaveManualKeys={handleSaveManualKeys}
				onUpload={handleUpload}
				onRegenerate={handleRegenerate}
				onCopyPublicKey={handleCopyPublicKey}
				onCopyPrivateKey={handleCopyPrivateKey}
				onSetKeyGenStep={setKeyGenStep}
				onSetShowKeySection={setShowKeySection}
				onRevealPrivateKey={handleRevealPrivateKey}
				onRevealWithMasterKey={handleRevealPrivateKeyWithMasterKey}
				onHidePrivateKey={() => {
					setPrivateKeyPem("");
					setCopyPrivateStatus("idle");
				}}
				webauthnAvailable={webauthnAvailable}
				passkeys={passkeys}
				passkeysBusy={passkeysBusy}
				onAddPasskey={handleAddPasskey}
				onDeletePasskey={handleDeletePasskey}
				onDeleteAccount={handleDeleteAccount}
			/>
		);
	}

	/* ─── Encrypt tab (wizard) ─── */

	function renderEncryptTab() {
		if (encryptedBlob) {
			return (
				<>
					<h2 className="section-title">암호화 완료</h2>
					<p className="section-desc">데이터가 안전하게 암호화되었습니다.</p>

					<div className="result-list">
						<div className="result-row">
							<span className="result-label">암호화 방식</span>
							<span className="result-value">{encryptAuthMode === "password" ? "비밀번호" : "공개키"}</span>
						</div>
						<div className="result-row">
							<span className="result-label">크기</span>
							<span className="result-value">{formatBytes(encryptedBlob.length)}</span>
						</div>
						<div className="result-row">
							<span className="result-label">파일명</span>
							<span className="result-value">{encryptedFileName}</span>
						</div>
					</div>

					<div className="btn-row">
						<button className="btn btn-secondary" onClick={resetEncryptionForm}>
							처음으로
						</button>
						<div style={{ display: "flex", gap: 8, alignItems: "center" }}>
							{encryptedBlob.length < 10240 && (
								<button
									type="button"
									className={`btn btn-secondary ${copyEncryptedStatus === "copied" ? "copy-feedback" : ""}`}
									onClick={handleCopyEncryptedBase64}
								>
									{copyEncryptedStatus === "copied" ? "✓ 복사됨" : "텍스트 복사"}
								</button>
							)}
							<button type="button" className="btn btn-primary" onClick={handleDownloadEncryptedBlob}>
								다운로드
							</button>
						</div>
					</div>
				</>
			);
		}

		return (
			<div className="step-animate" key={`enc-step-${encryptStep}`}>
				{encryptStep === 1 && (
					<>
						<div className="section-header">
							<h2 className="section-title">암호화</h2>
							{renderStepDots(3, encryptStep)}
						</div>
						<p className="section-desc">어떤 방식으로 데이터를 보호할까요?</p>
						<div className="option-cards">
							<button className="option-card" onClick={() => { setEncryptAuthMode("password"); setEncryptStep(2); }}>
								<span className="option-title">🔑 비밀번호</span>
								<span className="option-desc">비밀번호를 아는 사람만 열 수 있어요.</span>
							</button>
							<button className="option-card" onClick={() => { setEncryptAuthMode("publickey"); setEncryptStep(2); }}>
								<span className="option-title">👤 공개키</span>
								<span className="option-desc">지정한 상대방만 열 수 있도록 보호해요. 먼저 주소록에 상대방의 공개키를 등록해주세요.</span>
							</button>
						</div>
					</>
				)}

				{encryptStep === 2 && encryptAuthMode === "password" && (
					<>
						<div className="section-header">
							<h2 className="section-title">비밀번호 설정</h2>
							{renderStepDots(3, encryptStep)}
						</div>
						<p className="section-desc">암호화에 사용할 비밀번호를 입력하세요.</p>
						<div className="form-group">
							<label className="form-label">비밀번호</label>
							<input type="password" value={encryptPassword} onChange={(e) => setEncryptPassword(e.target.value)} placeholder="비밀번호 입력" autoFocus />
						</div>
						<div className="btn-row">
							<button className="btn btn-secondary" onClick={() => setEncryptStep(1)}>이전</button>
							<button className="btn btn-primary" disabled={!encryptPassword} onClick={() => setEncryptStep(3)}>다음</button>
						</div>
					</>
				)}

				{encryptStep === 2 && encryptAuthMode === "publickey" && (
					<>
						<div className="section-header">
							<h2 className="section-title">수신자 설정</h2>
							{renderStepDots(3, encryptStep)}
						</div>
						<p className="section-desc">암호화된 데이터를 받을 사람을 선택하세요.</p>
						<div className="form-group">
							<label className="form-label">수신자</label>
							<select value={encryptRecipientId} onChange={(e) => setEncryptRecipientId(e.target.value)}>
								<option value="">연락처에서 선택...</option>
								{contacts.map((c) => (
									<option key={c.id} value={c.id}>{c.contactUsername}</option>
								))}
							</select>
							{contacts.length === 0 && <span className="text-hint">주소록에 연락처를 먼저 추가하세요.</span>}
						</div>
						<label className="checkbox-row">
							<input
								type="checkbox"
								checked={encryptSignWithKey}
								onChange={(e) => { void handleEncryptSignWithKeyToggle(e.target.checked); }}
								disabled={encryptBusy || webauthnAuthBusy}
							/>
							<div className="checkbox-label-with-help">
								<span className="checkbox-text">내 개인키로 서명하기</span>
								<div className="help-icon-wrapper">
									<svg
										className="help-icon"
										width="14"
										height="14"
										viewBox="0 0 24 24"
										fill="none"
										stroke="currentColor"
										strokeWidth="2"
										strokeLinecap="round"
										strokeLinejoin="round"
										onMouseEnter={() => setShowSigningTooltip(true)}
										onMouseLeave={() => setShowSigningTooltip(false)}
										onClick={() => setShowSigningTooltip(!showSigningTooltip)}
									>
										<circle cx="12" cy="12" r="10" />
										<path d="M12 16v-4M12 8h.01" />
									</svg>
									{showSigningTooltip && (
										<div className="tooltip">
											내 개인키로 암호문에 서명하여 상대방은 이것이 진짜 나로부터 온 메시지임을 확인할 수 있어요.
										</div>
									)}
								</div>
							</div>
						</label>
						<div className="btn-row">
							<button className="btn btn-secondary" onClick={() => setEncryptStep(1)}>이전</button>
							<button className="btn btn-primary" disabled={!encryptRecipientId} onClick={() => setEncryptStep(3)}>다음</button>
						</div>
					</>
				)}

				{encryptStep === 3 && (
					<>
						<div className="section-header">
							<h2 className="section-title">데이터 입력</h2>
							{renderStepDots(3, encryptStep)}
						</div>
						<p className="section-desc">암호화할 내용을 입력하세요.</p>

						<div className="form-group">
							<label className="form-label">공개 메시지 (선택)</label>
							<input type="text" value={encryptMsg} onChange={(e) => setEncryptMsg(e.target.value)} placeholder="암호화 없이 표시되는 메시지" />
							<span className="form-hint">이 메시지는 복호화 없이도 볼 수 있어요</span>
						</div>

						<div className="tab-toggle">
							<button className={encryptMode === "file" ? "active" : ""} onClick={() => handleEncryptionModeChange("file")}>파일</button>
							<button className={encryptMode === "text" ? "active" : ""} onClick={() => handleEncryptionModeChange("text")}>텍스트</button>
						</div>

						{encryptMode === "file" ? (
							<div className="form-group">
								<div
									className={`file-drop ${isFileDragActive ? "active" : ""}`}
									onClick={(e) => {
										if (e.target === e.currentTarget && !encryptBusy) {
											encryptFileInputRef.current?.click();
										}
									}}
									onDragEnter={handleFileDragEnter}
									onDragOver={handleFileDragOver}
									onDragLeave={handleFileDragLeave}
									onDrop={handleFileDrop}
								>
									<input ref={encryptFileInputRef} id="encrypt-file" type="file" onChange={handleEncryptFileChange} disabled={encryptBusy} className="sr-only" />
									<label htmlFor="encrypt-file" className="file-drop-label">
										<div className="file-drop-icon">📁</div>
										<p className="file-drop-text">파일을 끌어놓거나 클릭하세요</p>
										<p className="file-drop-hint">브라우저에서 암호화됩니다</p>
									</label>
								</div>
								{encryptFile && (
									<div className="file-info-bar">
										<div>
											<span className="file-info-name">{encryptFile.name}</span>
											<span className="file-info-size"> · {formatBytes(encryptFile.size)}</span>
										</div>
										<button className="btn btn-ghost btn-sm" onClick={() => applySelectedEncryptFile(null)}>제거</button>
									</div>
								)}
							</div>
						) : (
							<div className="form-group">
								<label className="form-label">비밀 메시지</label>
								<textarea value={encryptSmsg} onChange={(e) => { setEncryptSmsg(e.target.value); setEncryptError(null); }} placeholder="암호화할 메시지 입력" />
							</div>
						)}

						{encryptBusy && <div className="progress-bar"><div className="progress-fill" /></div>}

						<div className="btn-row">
							<button className="btn btn-secondary" onClick={() => setEncryptStep(2)}>이전</button>
							<button className="btn btn-primary" disabled={encryptBusy} onClick={handleEncryptSubmit}>
								{encryptBusy ? "암호화 중..." : "암호화"}
							</button>
						</div>
					</>
				)}
			</div>
		);
	}

	/* ─── Decrypt tab (wizard) ─── */

	function renderDecryptTab() {
		if (decryptedResult) {
			return (
				<>
					<h2 className="section-title">복호화 결과</h2>
					<p className="section-desc">복호화가 성공적으로 완료되었습니다.</p>

					{decryptedResult.msg && (
						<div className="form-group">
							<label className="form-label">공개 메시지</label>
							<p className="result-value-text">{decryptedResult.msg}</p>
						</div>
					)}

					{decryptedResult.smsg && (
						<div className="form-group">
							<div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
								<label className="form-label">비밀 메시지</label>
								<button
									type="button"
									className={`btn btn-ghost btn-sm ${copySecretStatus === "copied" ? "copy-feedback" : ""}`}
									onClick={() => handleCopySecretMessage(decryptedResult.smsg)}
								>
									{copySecretStatus === "copied" ? "✓ 복사됨" : "복사"}
								</button>
							</div>
							<p className="result-value-text">{decryptedResult.smsg}</p>
						</div>
					)}

					<div className="form-group">
						<label className="form-label">서명 상태</label>
						<p className="result-value-text">
							{decryptedResult.verified === true && (
								<span style={{ color: "var(--success, #22c55e)", fontWeight: 600 }}>
									✓ 유효 (발신자 확인됨)
								</span>
							)}
							{decryptedResult.verified === false && (
								<span style={{ color: "var(--danger, #ef4444)", fontWeight: 600 }}>
									✗ 유효하지 않음 (경고)
								</span>
							)}
							{decryptedResult.verified === undefined && (
								<span style={{ color: "var(--text-hint)" }}>
									{decryptedResult.verifyError ? `- ${decryptedResult.verifyError}` : "- 서명 검증 생략됨 (공개키 미제공)"}
								</span>
							)}
						</p>
					</div>

					{decryptedResult.files.length > 0 && (
						<div className="form-group">
							<label className="form-label">추출된 파일 ({decryptedResult.files.length}개)</label>
							<div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
								{decryptedResult.files.map((f, i) => (
									<div key={i} className="file-info-bar" style={{ marginTop: 0 }}>
										<div>
											<span className="file-info-name">{f.name}</span>
											<span className="file-info-size"> · {formatBytes(f.data.length)}</span>
										</div>
										<button
											type="button"
											className="btn btn-secondary btn-sm"
											onClick={() => handleDownloadDecryptedFile(f.name, f.data)}
										>
											다운로드
										</button>
									</div>
								))}
							</div>
						</div>
					)}

					<div className="btn-row mt-3">
						<button className="btn btn-primary" onClick={resetDecryptForm}>처음으로</button>
					</div>
				</>
			);
		}

		return (
			<div className="step-animate" key={`dec-step-${decryptStep}`}>
				{decryptStep === 1 && (
					<>
						<div className="section-header">
							<h2 className="section-title">복호화</h2>
							{decryptDetected?.mode === "publickey" ? renderStepDots(3, decryptStep) : renderStepDots(2, decryptStep)}
						</div>
						<p className="section-desc">암호화된 데이터를 불러오세요.</p>

						<div className="tab-toggle">
							<button className={decryptMode === "file" ? "active" : ""} onClick={() => handleDecryptModeChange("file")}>파일</button>
							<button className={decryptMode === "text" ? "active" : ""} onClick={() => handleDecryptModeChange("text")}>텍스트</button>
						</div>

						{decryptMode === "file" ? (
							<div className="form-group">
								<div
									className={`file-drop ${isDecryptFileDragActive ? "active" : ""}`}
									onClick={(e) => {
										if (e.target === e.currentTarget && !decryptBusy) {
											decryptFileInputRef.current?.click();
										}
									}}
									onDragEnter={handleDecryptDragEnter}
									onDragOver={handleDecryptDragOver}
									onDragLeave={handleDecryptDragLeave}
									onDrop={handleDecryptFileDrop}
								>
									<input ref={decryptFileInputRef} id="decrypt-file" type="file" onChange={handleDecryptFileChange} disabled={decryptBusy} className="sr-only" />
									<label htmlFor="decrypt-file" className="file-drop-label">
										<div className="file-drop-icon">📂</div>
										<p className="file-drop-text">암호화된 파일을 끌어놓거나 클릭하세요</p>
										<p className="file-drop-hint">.yas 파일을 여기에 놓으세요</p>
									</label>
								</div>
								{decryptPayloadFile && (
									<div className="file-info-bar">
										<div>
											<span className="file-info-name">{decryptPayloadFile.name}</span>
											<span className="file-info-size"> · {formatBytes(decryptPayloadFile.size)}</span>
										</div>
										<button className="btn btn-ghost btn-sm" onClick={() => { setDecryptPayloadFile(null); setDecryptDetected(null); }}>제거</button>
									</div>
								)}
							</div>
						) : (
							<div className="form-group">
								<label className="form-label">암호문 텍스트 붙여넣기</label>
								<textarea
									value={decryptPayloadInput}
									onChange={(e) => {
										const val = e.target.value;
										setDecryptPayloadInput(val);
										setDecryptPayloadFile(null);
										setDecryptError(null);
										if (val.trim()) {
											try {
												const decoded = base64ToU8(cleanBase64Key(val));
												tryAutoDetect(decoded);
											} catch {
												setDecryptDetected(null);
											}
										} else { setDecryptDetected(null); }
									}}
									placeholder="암호문 텍스트를 입력하세요..."
									disabled={decryptBusy}
									rows={4}
								/>
							</div>
						)}

						<div className="btn-row btn-row-right">
							<button className="btn btn-primary" disabled={decryptMode === "file" ? !decryptPayloadFile : !decryptPayloadInput.trim()} onClick={handleDecryptAdvanceToStep2}>
								다음
							</button>
						</div>
					</>
				)}

				{decryptStep === 2 && (
					<>
						<div className="section-header">
							<h2 className="section-title">복호화 설정</h2>
							{decryptDetected?.mode === "publickey" ? renderStepDots(3, decryptStep) : renderStepDots(2, decryptStep)}
						</div>
						<p className="section-desc">
							{decryptDetected?.mode === "password" ? "복호화에 사용할 비밀번호를 입력하세요." : "복호화에 사용할 개인키를 인증하거나 입력하세요."}
						</p>

						{decryptDetected?.msg && (
							<div className="form-group">
								<label className="form-label">공개 메시지</label>
								<p className="public-msg-text">
									{decryptDetected.msg}
								</p>
							</div>
						)}

						{/* Password mode */}
						{decryptDetected?.mode === "password" && (
							<div className="form-group">
								<label className="form-label">비밀번호</label>
								<input
									type="password"
									value={decryptPassword}
									onChange={(e) => { setDecryptPassword(e.target.value); setDecryptError(null); }}
									placeholder="암호화에 사용한 비밀번호"
									disabled={decryptBusy}
									autoFocus
								/>
							</div>
						)}

						{/* Public key mode - Private key input */}
						{decryptDetected?.mode === "publickey" && (
							<>
								<div className="form-group">
									<label className="form-label">개인키</label>
									<div className="tab-toggle mb-2">
										<button
											className={decryptPrivateKeySource === "security" ? "active" : ""}
											onClick={() => {
												if (hasStoredPrivateKey && isAuthed) {
													setDecryptPrivateKeySource("security");
												} else {
													setDecryptPrivateKeySource("manual");
												}
											}}
										>
											패스키 / 마스터키로 인증
										</button>
										<button className={decryptPrivateKeySource === "manual" ? "active" : ""} onClick={() => setDecryptPrivateKeySource("manual")}>직접 입력</button>
									</div>

									{decryptPrivateKeySource === "security" ? (
										<>
											{hasStoredPrivateKey && isAuthed ? (
												<>
													<div className="btn-row" style={{ gap: 8 }}>
														{webauthnAvailable && passkeys.some((p) => p.hasMasterKey) && (
															<button className="btn btn-secondary btn-full" onClick={handleWebAuthnAuthenticate} disabled={decryptBusy || webauthnAuthBusy || busy}>
																{webauthnAuthBusy ? "인증 중..." : "🔐 패스키로 인증"}
															</button>
														)}
														<button className="btn btn-secondary btn-full" onClick={handleMasterKeyAuthenticate} disabled={decryptBusy || webauthnAuthBusy || busy}>
															🔑 마스터키로 인증
														</button>
													</div>
													{privateKeyPem && <p className="text-hint mt-3" style={{ color: "var(--success)" }}>✓ 인증 완료</p>}
												</>
											) : (
												<p className="text-hint">저장된 키가 없습니다. 직접 입력을 사용하세요.</p>
											)}
										</>
									) : (
										<textarea
											value={decryptPrivateKeyInput}
											onChange={(e) => { setDecryptPrivateKeyInput(e.target.value); setDecryptError(null); }}
											placeholder="개인키 텍스트를 입력하세요"
											disabled={decryptBusy}
											autoFocus
										/>
									)}
								</div>
							</>
						)}

						{decryptBusy && <div className="progress-bar"><div className="progress-fill" /></div>}

						<div className="btn-row">
							<button className="btn btn-secondary" onClick={() => setDecryptStep(1)}>이전</button>
							<button className="btn btn-primary" disabled={decryptBusy || (decryptDetected?.mode === "publickey" && decryptPrivateKeySource === "manual" && !decryptPrivateKeyInput.trim()) || (decryptDetected?.mode === "publickey" && decryptPrivateKeySource === "security" && !privateKeyPem) || (decryptDetected?.mode === "password" && !decryptPassword)} onClick={() => {
								if (decryptDetected?.mode === "publickey") {
									setDecryptStep(3);
								} else {
									handleDecryptSubmit();
								}
							}}>
								{decryptDetected?.mode === "publickey" ? "다음" : "복호화"}
							</button>
						</div>
					</>
				)}

				{decryptStep === 3 && decryptDetected?.mode === "publickey" && (
					<>
						<div className="section-header">
							<h2 className="section-title">서명 검증</h2>
							{renderStepDots(3, decryptStep)}
						</div>
						<p className="section-desc">발신자의 공개키를 입력하여 서명을 검증할 수 있습니다 (선택).</p>

						<div className="form-group">
							<label className="form-label">발신자의 공개키</label>
							<div className="tab-toggle mb-2">
								<button className={decryptPeerKeySource === "contact" ? "active" : ""} onClick={() => setDecryptPeerKeySource("contact")}>연락처에서</button>
								<button className={decryptPeerKeySource === "manual" ? "active" : ""} onClick={() => setDecryptPeerKeySource("manual")}>직접 입력</button>
							</div>
							{decryptPeerKeySource === "contact" ? (
								<select
									value={decryptSelectedContactId}
									onChange={(e) => {
										const id = e.target.value;
										setDecryptSelectedContactId(id);
										const contact = contacts.find((c) => c.id === id);
										setDecryptPeerPublicKey(contact?.publicKey ?? "");
									}}
									disabled={decryptBusy || contacts.length === 0}
								>
									<option value="">{contacts.length === 0 ? "저장된 연락처 없음" : "연락처 선택..."}</option>
									{contacts.map((c) => (
										<option key={c.id} value={c.id}>{c.contactUsername}{c.notes ? ` — ${c.notes}` : ""}</option>
									))}
								</select>
							) : (
								<textarea
									value={decryptPeerPublicKey}
									onChange={(e) => { setDecryptPeerPublicKey(e.target.value); setDecryptSelectedContactId(""); }}
									placeholder="공개키 텍스트 (선택)"
									disabled={decryptBusy}
								/>
							)}
							<span className="form-hint">서명 검증이 필요하지 않으면 비워도 됩니다</span>
						</div>

						{decryptBusy && <div className="progress-bar"><div className="progress-fill" /></div>}

						<div className="btn-row">
							<button className="btn btn-secondary" onClick={() => setDecryptStep(2)}>이전</button>
							<button className="btn btn-primary" disabled={decryptBusy || (decryptPrivateKeySource === "manual" && !decryptPrivateKeyInput.trim()) || (decryptPrivateKeySource === "security" && !privateKeyPem)} onClick={handleDecryptSubmit}>
								{decryptBusy ? "복호화 중..." : "복호화"}
							</button>
						</div>
					</>
				)}
			</div>
		);
	}

	/* ─── Tab content router ─── */

	function renderTabContent() {
		switch (tab) {
			case "contacts": return renderContactsTab();
			case "keys": return renderKeysTab();
			case "encrypt": return renderEncryptTab();
			case "decrypt": return renderDecryptTab();
		}
	}

	/* ─── Main layout ─── */

	return (
		<div className="page">
			<Toaster theme={resolvedDark ? "dark" : "light"} hasNav={true} />
			<div className="topbar">
				<div className="topbar-left">
					<span className="topbar-brand">YAS</span>
					<span className="topbar-user">{authUsername}</span>
				</div>
				<div className="topbar-right">
					<button
						className="theme-toggle"
						onClick={() => setThemeMode(prev => prev === "system" ? (resolvedDark ? "light" : "dark") : prev === "light" ? "dark" : "system")}
						title={themeMode === "system" ? "시스템 테마" : resolvedDark ? "다크 모드" : "라이트 모드"}
					>
						{themeMode === "system" ? (
							<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><rect x="2" y="3" width="20" height="14" rx="2" /><path d="M8 21h8" /><path d="M12 17v4" /></svg>
						) : resolvedDark ? (
							<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" /></svg>
						) : (
							<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="5" /><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42" /></svg>
						)}
					</button>
					<button
						type="button"
						className="topbar-delete-account"
						onClick={handleDeleteAccount}
						disabled={busy}
					>
						계정 탈퇴
					</button>
					<button className="topbar-logout" onClick={handleSignOut}>로그아웃</button>
				</div>
			</div>

			<nav className="pill-nav">
				<div className="pill-nav-inner" ref={navInnerRef}>
					{(["keys", "contacts", "encrypt", "decrypt"] as Tab[]).map((t) => {
						const ref = { contacts: navContactsRef, keys: navKeysRef, encrypt: navEncryptRef, decrypt: navDecryptRef }[t];
						const Icon = { contacts: IconContacts, keys: IconKey, encrypt: IconEncrypt, decrypt: IconDecrypt }[t];
						const title = { contacts: "주소록", keys: "내 키", encrypt: "암호화", decrypt: "복호화" }[t];
						return (
							<button
								key={t}
								ref={ref}
								className={`pill-nav-item ${tab === t ? "active" : ""}`}
								onClick={() => handleTabChange(t)}
								onPointerDown={() => { if (t !== tab) setPressedTab(t); }}
								onPointerUp={() => { setTimeout(() => setPressedTab(null), 30); }}
								onPointerLeave={() => setPressedTab(null)}
								onPointerCancel={() => setPressedTab(null)}
								title={title}
							>
								<Icon active={tab === t} />
							</button>
						);
					})}
				</div>
			</nav>

			<div
				className={`view-animate ${tabDirection === "right" ? "slide-right" : tabDirection === "left" ? "slide-left" : ""}`}
				key={tab}
			>
				{renderTabContent()}
			</div>

			{/* Contact modal */}
			{(contactModalOpen || contactModalClosing) && (
				<div className={`modal-overlay ${contactModalClosing ? "closing" : ""}`} onClick={(e) => { if (e.target === e.currentTarget) closeContactModal(); }}>
					<div className={`modal-box ${contactModalClosing ? "closing" : ""}`}>
						<h3 className="modal-title">{contactModalMode === "add" ? "연락처 추가" : "연락처 수정"}</h3>
						<form onSubmit={handleContactSubmit}>
							<div className="form-group">
								<label className="form-label">
									사용자 아이디
									<div className="help-icon-wrapper">
										<svg
											className="help-icon"
											width="16"
											height="16"
											viewBox="0 0 24 24"
											fill="none"
											stroke="currentColor"
											strokeWidth="2"
											strokeLinecap="round"
											strokeLinejoin="round"
											onMouseEnter={() => setShowUsernameTooltip(true)}
											onMouseLeave={() => setShowUsernameTooltip(false)}
											onClick={() => setShowUsernameTooltip(!showUsernameTooltip)}
										>
											<circle cx="12" cy="12" r="10" />
											<path d="M12 16v-4M12 8h.01" />
										</svg>
										{showUsernameTooltip && (
											<div className="tooltip">
												상대방이 서비스에 가입할 때 사용한 실제 아이디(username)를 정확히 입력해야 합니다.
											</div>
										)}
									</div>
								</label>
								<input
									type="text"
									value={contactForm.contactUsername}
									onChange={(e) => setContactForm((prev) => ({ ...prev, contactUsername: e.target.value }))}
									placeholder="아이디 입력"
									required
								/>
								<span className="form-hint">2~16자의 영문·숫자만 사용 가능</span>
							</div>
							<div className="form-group">
								<label className="form-label">메모 (선택)</label>
								<input type="text"
									value={contactForm.notes}
									onChange={(e) => setContactForm((prev) => ({ ...prev, notes: e.target.value }))}
									placeholder="간단한 메모"
								/>
							</div>
							<div className="modal-footer">
								<button type="button" className="btn btn-ghost" onClick={closeContactModal}>취소</button>
								<button type="submit" className="btn btn-primary" disabled={contactBusy || !contactForm.contactUsername.trim()}>
									{contactBusy ? "저장 중..." : contactModalMode === "add" ? "저장" : "수정"}
								</button>
							</div>
						</form>
					</div>
				</div>
			)}

			{/* Zero-Knowledge Passphrase / Account Password / Passkey prompt modal */}
			{passphrasePrompt && passphrasePrompt.isOpen && (
				<div
					className="modal-overlay"
					onClick={(e) => {
						if (e.target === e.currentTarget) {
							passphrasePrompt.resolve(null);
							setPassphrasePrompt(null);
						}
					}}
				>
					<div className="modal-box">
						<h3 className="modal-title">{passphrasePrompt.title}</h3>
						{passphrasePrompt.description && (
							<p style={{ fontSize: 13, color: "var(--text-muted)", marginBottom: 16, lineHeight: 1.5 }}>
								{passphrasePrompt.description}
							</p>
						)}
						<form
							onSubmit={(e) => {
								e.preventDefault();
								const pass = passphraseInput.trim();
								if (!pass && !passphrasePrompt.inputOptional && !passphrasePrompt.hideSecretInput) return;
								passphrasePrompt.resolve({
									secret: pass,
									extra: passphraseExtraInput.trim() || undefined,
								});
								setPassphrasePrompt(null);
							}}
						>
							{passphrasePrompt.isPassphraseCreation ? (
								<>
									<div
										className={`masterkey-display-card ${passphraseCopyStatus === "copied" ? "copied" : ""}`}
										onClick={handleCopyPassphrase}
										title="클릭하여 복사"
									>
										{isGeneratingPassphrase ? (
											<span className="masterkey-loading-text">
												<svg
													width="16"
													height="16"
													viewBox="0 0 24 24"
													fill="none"
													stroke="currentColor"
													strokeWidth="2"
													strokeLinecap="round"
													strokeLinejoin="round"
													className="animate-spin"
												>
													<path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" />
													<path d="M3 3v5h5" />
												</svg>
												생성 중...
											</span>
										) : (
											<p className="masterkey-display-text">{passphraseInput}</p>
										)}
									</div>

									<div className="modal-footer-split">
										<div className="modal-actions-left">
											<button
												type="button"
												className={`btn btn-secondary ${passphraseCopyStatus === "copied" ? "copy-feedback" : ""}`}
												onClick={handleCopyPassphrase}
												disabled={!passphraseInput.trim() || isGeneratingPassphrase}
											>
												{passphraseCopyStatus === "copied" ? (
													<>
														<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12" /></svg>
														<span>복사됨</span>
													</>
												) : (
													<>
														<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2" /><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" /></svg>
														<span>복사</span>
													</>
												)}
											</button>
											<button
												type="button"
												className="btn btn-secondary"
												onClick={handleRegeneratePassphrase}
												disabled={isGeneratingPassphrase}
											>
												<svg
													width="14"
													height="14"
													viewBox="0 0 24 24"
													fill="none"
													stroke="currentColor"
													strokeWidth="2"
													strokeLinecap="round"
													strokeLinejoin="round"
													className={isGeneratingPassphrase ? "animate-spin" : ""}
												>
													<path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" />
													<path d="M3 3v5h5" />
													<path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16" />
													<path d="M16 21h5v-5" />
												</svg>
												<span>다시 생성</span>
											</button>
										</div>
										<div className="modal-actions-right">
											<button
												type="button"
												className="btn btn-ghost"
												onClick={() => {
													passphrasePrompt.resolve(null);
													setPassphrasePrompt(null);
												}}
											>
												취소
											</button>
											<button
												type="submit"
												className="btn btn-primary"
												disabled={!passphraseInput.trim() || isGeneratingPassphrase}
											>
												{passphrasePrompt.confirmLabel || "확인"}
											</button>
										</div>
									</div>
								</>
							) : (
								<>
									{passphrasePrompt.extraInputLabel && (
										<div className="form-group mb-3">
											<label className="form-label">{passphrasePrompt.extraInputLabel}</label>
											<input
												type="text"
												value={passphraseExtraInput}
												onChange={(e) => setPassphraseExtraInput(e.target.value)}
												placeholder={passphrasePrompt.extraInputPlaceholder || ""}
												autoFocus={Boolean(passphrasePrompt.hideSecretInput)}
											/>
										</div>
									)}
									{!passphrasePrompt.hideSecretInput && (
										<div className="form-group mb-3">
											<label className="form-label">{passphrasePrompt.inputLabel || "마스터키"}</label>
											<div style={{ position: "relative" }}>
												<input
													type={showMaskedPassword ? "text" : "password"}
													value={passphraseInput}
													onChange={(e) => setPassphraseInput(e.target.value)}
													placeholder={passphrasePrompt.inputPlaceholder || "마스터키 입력..."}
													autoFocus={!passphrasePrompt.extraInputLabel}
													required={!passphrasePrompt.inputOptional}
													style={{ paddingRight: 48 }}
												/>
												<button
													type="button"
													onClick={() => setShowMaskedPassword(!showMaskedPassword)}
													style={{
														position: "absolute",
														right: 8,
														top: "50%",
														transform: "translateY(-50%)",
														background: "none",
														border: "none",
														color: "var(--text-muted)",
														cursor: "pointer",
														fontSize: 12,
														padding: "4px 8px",
													}}
													tabIndex={-1}
												>
													{showMaskedPassword ? "숨김" : "표시"}
												</button>
											</div>
										</div>
									)}
									<div className="modal-footer">
										<button
											type="button"
											className="btn btn-ghost"
											onClick={() => {
												passphrasePrompt.resolve(null);
												setPassphrasePrompt(null);
											}}
										>
											취소
										</button>
										<button
											type="submit"
											className={`btn ${passphrasePrompt.danger ? "btn-danger" : "btn-primary"}`}
											style={passphrasePrompt.danger ? { color: "#ef4444" } : undefined}
											disabled={!passphraseInput.trim() && !passphrasePrompt.inputOptional && !passphrasePrompt.hideSecretInput}
										>
											{passphrasePrompt.confirmLabel || "확인"}
										</button>
									</div>
								</>
							)}
						</form>
					</div>
				</div>
			)}
		</div>
	);
}

export default App;
