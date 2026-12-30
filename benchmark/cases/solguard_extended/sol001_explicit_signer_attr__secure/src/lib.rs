use anchor_lang::prelude::*;

declare_id!("SoLGuardBench001D1111111111111111111111111");

#[program]
pub mod explicit_signer_secure {
    use super::*;

    pub fn approve_epoch(ctx: Context<ApproveEpoch>, epoch: u64) -> Result<()> {
        ctx.accounts.state.last_epoch = epoch;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct ApproveEpoch<'info> {
    #[account(mut, has_one = authority)]
    pub state: Account<'info, EpochState>,
    /// CHECK: signature enforced declaratively via #[account(signer)]
    #[account(signer)]
    pub authority: AccountInfo<'info>,
}

#[account]
pub struct EpochState {
    pub authority: Pubkey,
    pub last_epoch: u64,
}
