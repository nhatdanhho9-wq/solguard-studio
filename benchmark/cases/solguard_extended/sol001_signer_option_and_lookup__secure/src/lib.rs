use anchor_lang::prelude::*;

declare_id!("SoLGuardBench001B1111111111111111111111111");

#[program]
pub mod signer_lookup_secure {
    use super::*;

    pub fn update_minter_quota(ctx: Context<UpdateMinterQuota>, new_quota: u64) -> Result<()> {
        ctx.accounts.minter.quota = new_quota;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct UpdateMinterQuota<'info> {
    pub admin: Signer<'info>,
    pub co_signer: Option<Signer<'info>>,
    /// CHECK: immutable PDA lookup key alongside enforced admin Signer
    pub minter_authority: UncheckedAccount<'info>,
    #[account(
        mut,
        has_one = admin,
        seeds = [b"minter", minter_authority.key().as_ref()],
        bump = minter.bump,
    )]
    pub minter: Account<'info, MinterState>,
}

#[account]
pub struct MinterState {
    pub admin: Pubkey,
    pub quota: u64,
    pub bump: u8,
}
