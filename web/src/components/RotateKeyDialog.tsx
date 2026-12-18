import { useEffect, useState } from 'react'
import { Button } from './Button'
import { Modal } from './Modal'

/**
 * Confirmation for rotating a router key.
 *
 * Rotating an installed router revokes the credential its tunnel is using right now, so the
 * operator has to type the router name to confirm. A router that has never exchanged a key has
 * nothing live to lose and only needs a plain confirmation.
 */
export function RotateKeyDialog({
  open,
  routerName,
  installed,
  loading,
  onClose,
  onConfirm,
}: {
  open: boolean
  routerName: string
  installed: boolean
  loading: boolean
  onClose: () => void
  onConfirm: () => void
}) {
  const [typed, setTyped] = useState('')
  useEffect(() => {
    if (!open) setTyped('')
  }, [open])
  const matches = typed.trim() === routerName

  if (!installed) {
    return (
      <Modal
        open={open}
        onClose={onClose}
        title={`Rotate the key for ${routerName}?`}
        description="The current key stops working immediately. A new one-line install command is generated and shown once - the router re-registers when you run it."
        size="sm"
        footer={
          <>
            <Button onClick={onClose} disabled={loading}>
              Cancel
            </Button>
            <Button variant="primary" onClick={onConfirm} loading={loading}>
              Rotate key
            </Button>
          </>
        }
      />
    )
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={`Rotate the key for ${routerName}?`}
      description="This router already has an installed key. Rotating revokes it immediately: the tunnel stays down until you run the new install command on the router."
      size="sm"
      dismissOnBackdrop={false}
      tone="danger"
      footer={
        <>
          <Button onClick={onClose} disabled={loading}>
            Cancel
          </Button>
          <Button
            variant="danger"
            icon="key"
            loading={loading}
            disabled={!matches}
            onClick={onConfirm}
          >
            Rotate key
          </Button>
        </>
      }
    >
      <label htmlFor="rotate-confirm-name" className="tg-label">
        Type the router name to confirm
      </label>
      <input
        id="rotate-confirm-name"
        data-autofocus
        value={typed}
        onChange={(e) => setTyped(e.target.value)}
        placeholder={routerName}
        autoComplete="off"
        className="tg-input font-mono"
      />
      <p className="tg-hint">
        {matches ? (
          <span className="text-danger">The router's key is revoked as soon as you confirm.</span>
        ) : (
          <>Expected: <span className="font-mono text-text">{routerName}</span></>
        )}
      </p>
    </Modal>
  )
}
