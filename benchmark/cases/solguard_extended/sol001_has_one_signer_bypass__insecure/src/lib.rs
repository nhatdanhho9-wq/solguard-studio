use anchor_lang::prelude::*;

declare_id!("SoLGuardBench001C1111111111111111111111111");

#[program]
pub mod signer_bypass_insecure {
    use super::*;

    pub fn pause_protocol(ctx: Context<PauseProtocol>) -> Result<()> {
        ctx.accounts.state.paused = true;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct PauseProtocol<'info> {
    #[account(mut, has_one = authority)]
    pub state: Account<'info, GlobalState>,
    /// CHECK: has_one = signer does NOT enforce Ed25519 signature check
    #[account(mut, has_one = signer)]
    pub authority: AccountInfo<'info>,
}

#[account]
pub struct GlobalState {
    pub authority: Pubkey,
    pub paused: bool,
}
