import { getPortalURL, queryClient } from "@/utils";
import {
  dismissAuthenticate,
  openAuthenticate,
  useAuthenticatePath,
} from "@/utils/authenticate";
import { Button, Modal } from "@mantine/core";
import { ExternalLink, ShieldCheck, X } from "lucide-react";

const AuthenticateDialog = () => {
  const path = useAuthenticatePath();

  return (
    <Modal
      opened={!!path}
      onClose={dismissAuthenticate}
      centered
      withCloseButton={false}
      closeOnEscape={false}
      onKeyDown={(event) => {
        if (event.key === "Escape") dismissAuthenticate();
      }}
      attributes={{ content: { "data-mantine-stop-propagation": "true" } }}
      padding={0}
      size="sm"
      zIndex={300}
    >
      <div className="flex flex-col">
        <div className="flex items-center gap-2 border-b border-slate-200 bg-slate-50/70 px-5 py-3.5">
          <ShieldCheck
            size={14}
            className="shrink-0 text-slate-500"
            strokeWidth={2.25}
            aria-hidden
          />
          <Modal.Title className="text-body font-semibold leading-5 text-slate-900">
            Verify your identity
          </Modal.Title>
        </div>

        <div className="flex flex-col gap-2 px-5 py-4 text-body font-normal text-slate-600">
          <p>You need to use one of your Authenticators before you can continue.</p>
          <p>
            This opens in a new tab. Come back here when you are done and try again.
          </p>
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-slate-200 bg-slate-50/70 px-5 py-3">
          <Button
            variant="default"
            size="sm"
            leftSection={<X size={13} strokeWidth={2.25} />}
            onClick={dismissAuthenticate}
            data-mantine-stop-propagation="true"
          >
            Cancel
          </Button>
          <Button
            size="sm"
            leftSection={<ExternalLink size={13} strokeWidth={2.25} />}
            onClick={() => openAuthenticate(queryClient, getPortalURL(path!))}
            data-mantine-stop-propagation="true"
            data-autofocus
          >
            Continue
          </Button>
        </div>
      </div>
    </Modal>
  );
};

export default AuthenticateDialog;
