use fedimint_core::core::ModuleInstanceId;
use fedimint_core::db::DatabaseTransaction;

/// A transaction that acts as isolated for module code but can be accessed as a
/// normal transaction in this crate.
pub struct ClientSMDatabaseTransaction<'inner, 'parent> {
    dbtx: &'inner mut DatabaseTransaction<'parent>,
    module_instance: ModuleInstanceId,
    abort_reason: Option<String>,
}

impl<'inner, 'parent> ClientSMDatabaseTransaction<'inner, 'parent> {
    pub fn new(
        dbtx: &'inner mut DatabaseTransaction<'parent>,
        module_instance: ModuleInstanceId,
    ) -> Self {
        Self {
            dbtx,
            module_instance,
            abort_reason: None,
        }
    }

    /// Returns the isolated database transaction for the module.
    pub fn module_tx(&mut self) -> DatabaseTransaction<'_> {
        self.dbtx
            .to_ref_with_prefix_module_id(self.module_instance)
            .0
            .into_nc()
    }

    /// Returns the non-isolated database transaction only accessible to the
    /// client internal code. This is useful for submitting Fedimint
    /// transactions from within state transitions.
    // TODO: We don't want the client module to call this directly, ideally this
    // would be private, but after we've split fedimint-client-module and fedimint-client
    // we need to make it public.
    #[doc(hidden)]
    pub fn global_tx(&mut self) -> &mut DatabaseTransaction<'parent> {
        self.dbtx
    }

    /// Gives up this state transition for now. Nothing it wrote is committed,
    /// the state it returns is ignored, and the executor runs it again later
    /// from the same state.
    ///
    /// For failures that a later attempt may not run into, and that should not
    /// end in a final state.
    pub fn abort_transition(&mut self, reason: impl std::fmt::Display) {
        self.abort_reason = Some(reason.to_string());
    }

    /// Why the transition was aborted, see [`Self::abort_transition`]
    #[doc(hidden)]
    pub fn abort_reason(self) -> Option<String> {
        self.abort_reason
    }

    pub(crate) fn module_id(&self) -> ModuleInstanceId {
        self.module_instance
    }
}
