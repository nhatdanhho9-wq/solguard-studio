use anchor_lang::prelude::*;

declare_id!("SoLGuardBench002A1111111111111111111111111");

#[program]
pub mod escrow_unconstrained_insecure {
    use super::*;

    pub fn update_escrow_terms(ctx: Context<UpdateEscrow>, expected_out: u64) -> Result<()> {
        ctx.accounts.escrow.expected_out = expected_out;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct UpdateEscrow<'info> {
    #[account(mut)]
    pub escrow: Account<'info, EscrowState>,
    pub maker: Signer<'info>,
}

#[account]
pub struct EscrowState {
    pub maker: Pubkey,
    pub expected_out: u64,
}
